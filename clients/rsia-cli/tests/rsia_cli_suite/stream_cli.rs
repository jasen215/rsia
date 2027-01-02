#![allow(dead_code, unused_imports)]
//! `commands::stream` and `commands::approval`: approval decisions, the frozen
//! exit-code mapping, and interrupt delivery.

#![cfg(unix)]

use std::collections::BTreeSet;

use rsia_cli::cli::ApprovalPolicy;
use rsia_cli::commands::approval::ApprovalGate;
use rsia_cli::commands::connect_options;
use rsia_cli::commands::stream::{Interrupts, TurnOutcome, exit_code_for_turn};
use rsia_protocol::{ApprovalDecision, Capability, ErrorCode, TurnEndReason, TurnId};
use serde_json::json;

/// A minimal finished turn for `reason`.
fn outcome(reason: TurnEndReason) -> TurnOutcome {
    TurnOutcome {
        turn_id: TurnId::new(),
        reason,
        output_message_id: None,
        usage: None,
        error_code: None,
    }
}

/// A cancelled turn carrying the emergency-stop error code.
fn outcome_estop() -> TurnOutcome {
    TurnOutcome {
        turn_id: TurnId::new(),
        reason: TurnEndReason::Cancelled,
        output_message_id: None,
        usage: None,
        error_code: Some(ErrorCode::EstopActive),
    }
}

#[tokio::test]
async fn approval_decisions_follow_the_policy() {
    let deny = ApprovalGate {
        policy: ApprovalPolicy::Deny,
        allow: ["fs.read".into()].into(),
        prompt: None,
    };
    assert_eq!(
        deny.decide(&json!({"tool_id": "fs.read"})).await,
        (ApprovalDecision::Allow, None)
    );
    assert_eq!(
        deny.decide(&json!({"tool_id": "shell.exec"})).await,
        (ApprovalDecision::Deny, None)
    );
    let allow = ApprovalGate {
        policy: ApprovalPolicy::Allow,
        allow: BTreeSet::new(),
        prompt: None,
    };
    assert_eq!(
        allow.decide(&json!({"tool_id": "shell.exec"})).await,
        (ApprovalDecision::Allow, None)
    );
}

#[test]
fn turn_reasons_map_to_the_frozen_exit_codes() {
    assert_eq!(exit_code_for_turn(&outcome(TurnEndReason::Completed)), 0);
    assert_eq!(exit_code_for_turn(&outcome(TurnEndReason::Forked)), 0);
    assert_eq!(exit_code_for_turn(&outcome(TurnEndReason::Cancelled)), 130);
    assert_eq!(exit_code_for_turn(&outcome(TurnEndReason::Failed)), 1);
    assert_eq!(
        exit_code_for_turn(&outcome(TurnEndReason::BudgetExceeded)),
        1
    );
    assert_eq!(exit_code_for_turn(&outcome_estop()), 6);
}

#[test]
fn the_connection_declares_approval() {
    assert!(connect_options().accepts.contains(&Capability::Approval));
}

#[test]
fn turn_outcome_parses_null_optional_fields() {
    let payload = json!({
        "turn_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1A",
        "reason": "completed",
        "usage": null,
        "output_message_id": null,
    });
    let outcome = TurnOutcome::from_payload(&payload).unwrap();
    assert_eq!(outcome.reason, TurnEndReason::Completed);
    assert_eq!(outcome.output_message_id, None);
    assert_eq!(outcome.usage, None);
    assert_eq!(outcome.error_code, None);
}

#[test]
fn turn_outcome_parses_error_code_and_usage() {
    let payload = json!({
        "turn_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1A",
        "reason": "cancelled",
        "usage": {"tokens_in": 12},
        "error_code": "estop_active",
    });
    let outcome = TurnOutcome::from_payload(&payload).unwrap();
    assert_eq!(outcome.reason, TurnEndReason::Cancelled);
    assert_eq!(outcome.error_code, Some(ErrorCode::EstopActive));
    assert_eq!(outcome.usage, Some(json!({"tokens_in": 12})));
}

#[tokio::test]
async fn interrupt_channel_delivers_events_and_closes() {
    let (mut interrupts, tx) = Interrupts::channel();
    tx.send(()).await.unwrap();
    assert_eq!(interrupts.recv().await, Some(()));
    tx.send(()).await.unwrap();
    tx.send(()).await.unwrap();
    assert_eq!(interrupts.recv().await, Some(()));
    assert_eq!(interrupts.recv().await, Some(()));
    drop(tx);
    assert_eq!(interrupts.recv().await, None);
}

#[test]
fn the_approval_prompt_prefers_the_display_line() {
    let text = rsia_cli::commands::approval::prompt_text(&json!({
        "summary": "shell command level=confirm ruleset=...",
        "display": {"action": "run_command", "target": "cargo test"}
    }));
    assert_eq!(text, "run_command cargo test");
}

#[test]
fn the_approval_prompt_falls_back_to_summary_without_a_display() {
    let text = rsia_cli::commands::approval::prompt_text(&json!({
        "summary": "shell command level=confirm"
    }));
    assert_eq!(text, "shell command level=confirm");
}

#[test]
fn a_malformed_display_falls_back_to_summary() {
    let text = rsia_cli::commands::approval::prompt_text(&json!({
        "summary": "run rm",
        "display": {"action": "run_command"}
    }));
    assert_eq!(text, "run rm");
}

#[test]
fn a_private_network_tool_prompt_appends_the_warning() {
    let text = rsia_cli::commands::approval::prompt_text(&json!({
        "summary": "a sandboxed network request needs approval",
        "display": {"action": "network", "target": "127.0.0.1"}
    }));
    assert!(text.starts_with("network 127.0.0.1\n"), "{text}");
    assert!(text.contains("is a private-network address"), "{text}");
    assert!(text.contains("ALL TCP ports"), "{text}");
}

#[test]
fn a_public_network_prompt_stays_one_line() {
    let text = rsia_cli::commands::approval::prompt_text(&json!({
        "summary": "a sandboxed network request needs approval",
        "display": {"action": "network", "target": "api.github.com"}
    }));
    assert_eq!(text, "network api.github.com");
}
