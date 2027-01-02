#![allow(dead_code, unused_imports)]
//! The one-time local startup prompt for workspace trust (spec 249).

use crate::support;

use crossterm::event::{KeyCode, KeyModifiers};
use rsia_protocol::WorkspaceTrust;
use rsia_tui::PanelKind;
use support::fake_daemon::{
    fake_ephemeral_without_ui_page, fake_with_workspace_get_failure, fake_with_workspace_trust,
};
use support::harness::Harness;

const WIDTH: u16 = 120;
const HEIGHT: u16 = 30;

/// Waits until startup has opened the untrusted prompt and drawn it.
async fn wait_for_startup_prompt(harness: &mut Harness) {
    harness
        .wait_until("the startup trust prompt", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.panel_kind == Some(PanelKind::Trust) && frame.text.contains("keep untrusted")
            })
        })
        .await;
}

/// Lets startup finish and forces one frame, for the cases that must not
/// prompt at all (a headless loop otherwise draws only on input).
async fn run_startup_without_prompt(harness: &mut Harness) {
    harness.run_until_quiet().await;
    harness
        .wait_until("the startup attach", |_, daemon| {
            daemon.attach_from_seq() != 0
        })
        .await;
    harness.run_until_quiet().await;
    harness.prime_frame(WIDTH, HEIGHT);
    harness.run_until_quiet().await;
}

#[tokio::test(start_paused = true)]
async fn ac4_startup_prompts_for_an_untrusted_workspace() {
    let (factory, daemon) = fake_with_workspace_trust(WorkspaceTrust::Untrusted);
    let mut harness = Harness::with_daemon(factory, daemon, WIDTH, HEIGHT);

    wait_for_startup_prompt(&mut harness).await;

    assert!(
        harness.daemon.workspace_update_requests().is_empty(),
        "opening the prompt writes nothing"
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac4_default_enter_keeps_untrusted_and_writes_nothing() {
    let (factory, daemon) = fake_with_workspace_trust(WorkspaceTrust::Untrusted);
    let mut harness = Harness::with_daemon(factory, daemon, WIDTH, HEIGHT);
    wait_for_startup_prompt(&mut harness).await;

    harness.enter().await;
    harness
        .wait_until("the closed prompt", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.panel_kind.is_none())
        })
        .await;

    assert!(harness.daemon.workspace_update_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac4_choosing_trust_writes_the_existing_update_path() {
    let (factory, daemon) = fake_with_workspace_trust(WorkspaceTrust::Untrusted);
    let mut harness = Harness::with_daemon(factory, daemon, WIDTH, HEIGHT);
    wait_for_startup_prompt(&mut harness).await;

    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.enter().await;
    harness
        .wait_until("the workspace.update request", |_, daemon| {
            !daemon.workspace_update_requests().is_empty()
        })
        .await;

    let requests = harness.daemon.workspace_update_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["workspace_id"], "workspace-a");
    assert_eq!(requests[0]["trust"], "trusted");
    assert!(
        requests[0]["idempotency_key"].is_string(),
        "the update carries an idempotency key: {}",
        requests[0]
    );

    harness
        .wait_until("the applied trust note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("applies from the next turn"))
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac4_escape_keeps_untrusted() {
    let (factory, daemon) = fake_with_workspace_trust(WorkspaceTrust::Untrusted);
    let mut harness = Harness::with_daemon(factory, daemon, WIDTH, HEIGHT);
    wait_for_startup_prompt(&mut harness).await;

    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness
        .wait_until("the closed prompt", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.panel_kind.is_none())
        })
        .await;

    assert!(harness.daemon.workspace_update_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac4_a_trust_read_failure_shows_no_prompt() {
    let (factory, daemon) = fake_with_workspace_get_failure();
    let mut harness = Harness::with_daemon(factory, daemon, WIDTH, HEIGHT);
    run_startup_without_prompt(&mut harness).await;

    assert!(!harness.frames_contain("keep untrusted"));
    assert!(
        !harness
            .snapshot()
            .iter()
            .any(|frame| frame.panel_kind == Some(PanelKind::Trust))
    );
    assert!(harness.daemon.workspace_update_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac4_an_ephemeral_workspace_shows_no_prompt() {
    let (factory, daemon) = fake_ephemeral_without_ui_page();
    let mut harness = Harness::with_daemon(factory, daemon, WIDTH, HEIGHT);
    run_startup_without_prompt(&mut harness).await;

    assert!(!harness.frames_contain("keep untrusted"));
    assert!(
        !harness
            .snapshot()
            .iter()
            .any(|frame| frame.panel_kind == Some(PanelKind::Trust))
    );
    assert!(harness.daemon.workspace_update_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac4_a_trusted_workspace_shows_no_prompt() {
    let (factory, daemon) = fake_with_workspace_trust(WorkspaceTrust::Trusted);
    let mut harness = Harness::with_daemon(factory, daemon, WIDTH, HEIGHT);
    run_startup_without_prompt(&mut harness).await;

    assert!(!harness.frames_contain("keep trusted"));
    assert!(
        !harness
            .snapshot()
            .iter()
            .any(|frame| frame.panel_kind == Some(PanelKind::Trust))
    );
    assert!(harness.daemon.workspace_update_requests().is_empty());
    harness.close_input();
}
