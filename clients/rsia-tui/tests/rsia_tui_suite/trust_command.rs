#![allow(dead_code, unused_imports)]
//! `/trust` reads the current workspace trust and writes it through the
//! existing `workspace.update` path (spec 249).

use crate::support;

use crossterm::event::{KeyCode, KeyModifiers};
use rsia_protocol::WorkspaceTrust;
use rsia_tui::PanelKind;
use support::fake_daemon::{
    fake_ephemeral_without_ui_page, fake_with_workspace_get_failure, fake_with_workspace_trust,
    fake_with_workspace_update_failure,
};
use support::harness::Harness;

/// Dismisses the one-time startup prompt an untrusted workspace opens, which
/// would otherwise consume the keys meant for `/trust`.
async fn dismiss_startup_prompt(harness: &mut Harness) {
    harness
        .wait_until("the startup trust prompt", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.panel_kind == Some(PanelKind::Trust))
        })
        .await;
    harness.enter().await;
    harness
        .wait_until("the closed startup prompt", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.panel_kind.is_none())
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn ac4_trust_shows_the_current_state_and_can_untrust() {
    let (factory, daemon) = fake_with_workspace_trust(WorkspaceTrust::Trusted);
    let mut harness = Harness::with_daemon(factory, daemon, 120, 30);
    harness.run_until_quiet().await;
    harness.type_text("/trust").await;
    harness.enter().await;
    harness
        .wait_until("the trusted picker", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.panel_kind == Some(PanelKind::Trust) && frame.text.contains("trusted")
            })
        })
        .await;

    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.enter().await;
    harness
        .wait_until("the workspace.update request", |_, daemon| {
            !daemon.workspace_update_requests().is_empty()
        })
        .await;
    let requests = harness.daemon.workspace_update_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["trust"], "untrusted");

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
async fn ac6_a_trust_change_requeries_the_loaded_skills() {
    let (factory, daemon) = fake_with_workspace_trust(WorkspaceTrust::Trusted);
    let mut harness = Harness::with_daemon(factory, daemon, 120, 30);
    harness
        .wait_until("the attach skill seed", |_, daemon| {
            daemon.skills_list_requests() == 1
        })
        .await;
    let seeded = 1;

    harness.type_text("/trust").await;
    harness.enter().await;
    harness
        .wait_until("the trusted picker", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.panel_kind == Some(PanelKind::Trust))
        })
        .await;
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.enter().await;
    harness
        .wait_until("the applied trust note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("applies from the next turn"))
        })
        .await;
    harness
        .wait_until("the trust-triggered skill query", |_, daemon| {
            daemon.skills_list_requests() == seeded + 1
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac4_default_enter_keeps_the_current_trust_and_writes_nothing() {
    let (factory, daemon) = fake_with_workspace_trust(WorkspaceTrust::Untrusted);
    let mut harness = Harness::with_daemon(factory, daemon, 120, 30);
    harness.run_until_quiet().await;
    dismiss_startup_prompt(&mut harness).await;
    harness.type_text("/trust").await;
    harness.enter().await;
    harness
        .wait_until("the untrusted picker", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.panel_kind == Some(PanelKind::Trust) && frame.text.contains("untrusted")
            })
        })
        .await;

    harness.enter().await;
    harness
        .wait_until("the closed picker", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.panel_kind.is_none())
        })
        .await;
    assert!(harness.daemon.workspace_update_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac4_a_failed_update_reports_the_failure_and_no_success() {
    let (factory, daemon) = fake_with_workspace_update_failure(WorkspaceTrust::Untrusted);
    let mut harness = Harness::with_daemon(factory, daemon, 120, 30);
    harness.run_until_quiet().await;
    dismiss_startup_prompt(&mut harness).await;
    let seeded = harness.daemon.skills_list_requests();
    harness.type_text("/trust").await;
    harness.enter().await;
    harness
        .wait_until("the untrusted picker", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.panel_kind == Some(PanelKind::Trust))
        })
        .await;

    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.enter().await;
    harness
        .wait_until("the failed update note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("workspace trust update failed"))
        })
        .await;
    assert!(
        !harness.frames_contain("applies from the next turn"),
        "a failed update must not claim the change applies"
    );
    assert_eq!(
        harness.daemon.skills_list_requests(),
        seeded,
        "a failed update must not re-query"
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac4_trust_on_an_ephemeral_workspace_writes_nothing() {
    let (factory, daemon) = fake_ephemeral_without_ui_page();
    let mut harness = Harness::with_daemon(factory, daemon, 120, 30);
    harness.run_until_quiet().await;
    harness.type_text("/trust").await;
    harness.enter().await;
    harness
        .wait_until("the ephemeral note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("ephemeral"))
        })
        .await;
    assert!(
        !harness
            .snapshot()
            .iter()
            .any(|frame| frame.panel_kind == Some(PanelKind::Trust)),
        "the ephemeral workspace opens no trust panel"
    );
    assert!(harness.daemon.workspace_update_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac4_trust_reports_a_read_failure_without_opening() {
    let (factory, daemon) = fake_with_workspace_get_failure();
    let mut harness = Harness::with_daemon(factory, daemon, 120, 30);
    harness.run_until_quiet().await;
    harness.type_text("/trust").await;
    harness.enter().await;
    harness
        .wait_until("the read failure note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("trust read failed"))
        })
        .await;
    assert!(
        !harness
            .snapshot()
            .iter()
            .any(|frame| frame.panel_kind == Some(PanelKind::Trust)),
        "a failed read opens no trust panel"
    );
    assert!(harness.daemon.workspace_update_requests().is_empty());
    harness.close_input();
}
