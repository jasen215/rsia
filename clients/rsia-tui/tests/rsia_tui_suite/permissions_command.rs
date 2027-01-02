#![allow(dead_code, unused_imports)]
//! `/permissions` renders rules and sends the exact list/add/revoke requests.

use crate::support;

use rsia_protocol::PermissionRuleId;
use serde_json::json;
use support::fake_daemon::fake_with_page;
use support::harness::Harness;

fn rules_fixture(id: &str) -> serde_json::Value {
    json!({
        "generation": 3,
        "rules": [{
            "id": id,
            "effect": "allow",
            "scope": "project",
            "matcher": {"type": "command_prefix", "argv": ["cargo", "test"]},
            "created_at": 0,
            "active": true,
            "summary": "cargo test"
        }],
        "errors": []
    })
}

#[tokio::test(start_paused = true)]
async fn list_renders_one_row_per_rule_with_scope_effect_and_matcher() {
    let id = PermissionRuleId::new().to_string();
    let (factory, daemon) = fake_with_page(0);
    let daemon = daemon.with_rules(rules_fixture(&id));
    let mut harness = Harness::with_daemon(factory, daemon, 120, 30);
    harness.run_until_quiet().await;
    harness.type_text("/permissions list").await;
    harness.enter().await;
    harness
        .wait_until("the rules card", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("command_prefix"))
        })
        .await;
    let text = harness.last_frame();
    assert!(text.contains(&id), "{text}");
    assert!(text.contains("project"), "{text}");
    assert!(text.contains("allow"), "{text}");
    assert!(
        text.contains("command_prefix [\"cargo\",\"test\"]"),
        "{text}"
    );
    assert!(text.contains("cargo test"), "{text}");
    assert_eq!(harness.daemon.rules_list_params().len(), 1);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn add_with_scope_user_sends_a_user_scope_request() {
    let (factory, daemon) = fake_with_page(0);
    let mut harness = Harness::with_daemon(factory, daemon, 120, 30);
    harness.run_until_quiet().await;
    harness
        .type_text("/permissions add --scope user -- cargo test")
        .await;
    harness.enter().await;
    harness
        .wait_until("the add request", |_, daemon| {
            !daemon.rules_add_params().is_empty()
        })
        .await;
    let params = harness.daemon.rules_add_params();
    assert_eq!(params.len(), 1);
    assert_eq!(params[0]["scope"], "user");
    assert_eq!(params[0]["effect"], "allow");
    assert_eq!(params[0]["matcher"]["type"], "command_prefix");
    assert_eq!(params[0]["matcher"]["argv"], json!(["cargo", "test"]));
    assert_eq!(harness.daemon.rules_add_keys(), vec![true]);
    harness
        .wait_until("the add confirmation card", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame
                    .text
                    .contains("added user rule with effect allow: added rule")
            })
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn everything_after_the_boundary_is_a_rule_word() {
    let (factory, daemon) = fake_with_page(0);
    let mut harness = Harness::with_daemon(factory, daemon, 120, 30);
    harness.run_until_quiet().await;
    harness
        .type_text("/permissions add --effect deny -- cargo test --root /srv")
        .await;
    harness.enter().await;
    harness
        .wait_until("the add request", |_, daemon| {
            !daemon.rules_add_params().is_empty()
        })
        .await;
    let params = harness.daemon.rules_add_params();
    assert_eq!(params[0]["effect"], "deny");
    assert_eq!(
        params[0]["matcher"]["argv"],
        json!(["cargo", "test", "--root", "/srv"])
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_command_rule_without_the_boundary_is_a_usage_error() {
    let (factory, daemon) = fake_with_page(0);
    let mut harness = Harness::with_daemon(factory, daemon, 120, 30);
    harness.run_until_quiet().await;
    harness.type_text("/permissions add cargo test").await;
    harness.enter().await;
    harness
        .wait_until("the usage note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("usage: /permissions"))
        })
        .await;
    assert!(harness.daemon.rules_add_params().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_help_word_after_the_boundary_is_a_rule_word() {
    let (factory, daemon) = fake_with_page(0);
    let mut harness = Harness::with_daemon(factory, daemon, 120, 30);
    harness.run_until_quiet().await;
    harness.type_text("/permissions add -- cargo --help").await;
    harness.enter().await;
    harness
        .wait_until("the add request", |_, daemon| {
            !daemon.rules_add_params().is_empty()
        })
        .await;
    let params = harness.daemon.rules_add_params();
    assert_eq!(params[0]["matcher"]["argv"], json!(["cargo", "--help"]));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn revoke_last_sends_a_revoke_without_an_id() {
    let (factory, daemon) = fake_with_page(0);
    let mut harness = Harness::with_daemon(factory, daemon, 120, 30);
    harness.run_until_quiet().await;
    harness.type_text("/permissions revoke last").await;
    harness.enter().await;
    harness
        .wait_until("the revoke request", |_, daemon| {
            !daemon.rules_revoke_params().is_empty()
        })
        .await;
    let params = harness.daemon.rules_revoke_params();
    assert_eq!(params.len(), 1);
    assert!(params[0].get("rule_id").is_none(), "{}", params[0]);
    assert_eq!(params[0]["all"], false);
    assert_eq!(params[0]["scope"], "project");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn revoke_all_without_a_scope_is_a_usage_error() {
    let (factory, daemon) = fake_with_page(0);
    let mut harness = Harness::with_daemon(factory, daemon, 120, 30);
    harness.run_until_quiet().await;
    harness.type_text("/permissions revoke --all").await;
    harness.enter().await;
    harness
        .wait_until("the usage note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("usage: /permissions"))
        })
        .await;
    assert!(harness.daemon.rules_revoke_params().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn the_old_approvals_line_sends_text_and_never_calls_the_rules_api() {
    let (factory, daemon) = fake_with_page(0);
    let mut harness = Harness::with_daemon(factory, daemon, 120, 30);
    harness.run_until_quiet().await;
    harness.type_text("/approvals list").await;
    harness.enter().await;
    harness.wait_for_text_turn(1).await;
    let requests = harness.daemon.turn_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].text, "/approvals list");
    assert!(harness.daemon.rules_list_params().is_empty());
    assert!(harness.daemon.rules_add_params().is_empty());
    assert!(harness.daemon.rules_revoke_params().is_empty());
    let frame = harness.snapshot().last().cloned().expect("a frame");
    assert_eq!(frame.draft, "");
    assert_eq!(frame.status_note, None, "no unknown-command note");
    harness.close_input();
}
