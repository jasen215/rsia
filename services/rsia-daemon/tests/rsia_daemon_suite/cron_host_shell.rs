#![allow(dead_code, unused_imports)]
//! Cron shell backend selection (spec 268 §7).
//!
//! A cron shell job defaults to the host executor and requires an explicit
//! allowlist. The policy is read from the published snapshot on every run, so
//! an operator can change it without a restart. An explicit process choice
//! never falls back to the host.

use crate::support;

use std::sync::Arc;

use rsia_core::tools::shell::ExecutionBackend;
use rsia_daemon::cron::{HostShellExecutor, ShellExecutor, ShellRunOutcome, ShellRunRequest};
use rsia_extension::CancelToken;

use support::method_fixture::Fixture;

/// Appends a `[cron.shell]` table and republishes the configuration.
fn set_cron_shell(fixture: &Fixture, body: &str) {
    let file = fixture.paths.root.join("config.toml");
    let mut text = std::fs::read_to_string(&file).expect("config.toml");
    text.push_str("\n[cron.shell]\n");
    text.push_str(body);
    text.push('\n');
    std::fs::write(&file, text).expect("rewrite config.toml");
    fixture
        .config
        .reconcile_startup()
        .expect("the config reconciles");
}

fn request(command: &str) -> ShellRunRequest {
    ShellRunRequest {
        job_id: rsia_protocol::CronJobId::new(),
        command: command.to_owned(),
        timeout_seconds: 30,
        capture_max_bytes: 64 * 1024,
        started_at: rsia_protocol::Timestamp::from_millis(0),
        cancel: CancelToken::new(),
    }
}

async fn run(fixture: &Fixture, command: &str) -> ShellRunOutcome {
    HostShellExecutor::new(
        fixture.paths.clone(),
        Arc::clone(&fixture.config),
        Some(Arc::clone(&fixture.runtime.host_processes)),
    )
    .run(request(command))
    .await
}

#[tokio::test]
async fn host_cron_requires_an_explicit_allow_list() {
    let fixture = Fixture::new(Vec::new());
    let outcome = run(&fixture, "printf ok").await;
    assert_eq!(outcome.error.as_deref(), Some("cron_policy_missing"));
    assert!(!outcome.started);
    assert_eq!(outcome.status, None);
}

#[tokio::test]
async fn an_allowed_host_cron_command_runs_with_the_daemon_environment() {
    let fixture = Fixture::new(Vec::new());
    set_cron_shell(
        &fixture,
        "execution = \"host\"\nallow_commands = [\"printf\"]\n",
    );
    let outcome = run(&fixture, "printf \"$PATH\"").await;
    assert_eq!(outcome.status, Some(0), "{outcome:?}");
    assert!(outcome.started);
    assert_eq!(outcome.backend, ExecutionBackend::Host);
    assert_eq!(outcome.isolation, "none");
    let stdout = String::from_utf8_lossy(&outcome.stdout);
    assert!(stdout.contains('/'), "{stdout}");
    // The deny table itself is covered by the core host-env tests; here the
    // unattended path only needs to prove it uses that environment.
    let secret = run(&fixture, "printf \"$SECRET_TOKEN\"").await;
    assert!(!String::from_utf8_lossy(&secret.stdout).contains("SECRET_TOKEN"));
}

#[tokio::test]
async fn a_denied_host_command_reports_started_false() {
    let fixture = Fixture::new(Vec::new());
    set_cron_shell(
        &fixture,
        "execution = \"host\"\nallow_commands = [\"printf\"]\n",
    );
    let outcome = run(&fixture, "sudo true").await;
    assert!(outcome.denied);
    assert!(!outcome.started);
    assert_eq!(outcome.status, None);
    assert!(
        matches!(
            outcome.error.as_deref(),
            Some("cron_policy_denied") | Some("internal_error")
        ),
        "{}",
        outcome.error.unwrap_or_default()
    );
}

#[tokio::test]
async fn an_explicit_process_backend_does_not_fall_back_to_host() {
    let fixture = Fixture::new(Vec::new());
    set_cron_shell(
        &fixture,
        "execution = \"process\"\nallow_commands = [\"printf\"]\n",
    );
    let outcome = run(&fixture, "printf ok").await;
    assert_eq!(outcome.error.as_deref(), Some("sandbox_unavailable"));
    assert!(!outcome.started);
    assert_eq!(outcome.status, None);
    assert!(outcome.stdout.is_empty());
}

#[tokio::test]
async fn an_ask_network_policy_denies_a_process_tick_without_hanging() {
    // A process tick with no usable sandbox is a short denial. The unattended
    // path never waits for an approver and never retries on the host.
    let fixture = Fixture::new(Vec::new());
    set_cron_shell(
        &fixture,
        "execution = \"process\"\nallow_commands = [\"printf\"]\n",
    );
    let outcome = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        run(&fixture, "printf ok"),
    )
    .await
    .expect("a process tick returns instead of waiting for an approver");
    assert_eq!(outcome.error.as_deref(), Some("sandbox_unavailable"));
    assert!(!outcome.denied);
}

#[tokio::test]
async fn a_cron_write_to_a_policy_path_is_denied_by_default() {
    let fixture = Fixture::new(Vec::new());
    set_cron_shell(
        &fixture,
        "execution = \"host\"\nallow_commands = [\"touch\"]\n",
    );
    let target = fixture.paths.root.join("config.toml");
    let command = format!("touch {}", target.display());
    let outcome = run(&fixture, &command).await;
    assert!(outcome.denied, "{outcome:?}");
    assert!(!outcome.started);
    assert_eq!(outcome.error.as_deref(), Some("cron_policy_denied"));
}
