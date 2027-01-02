#![allow(dead_code, unused_imports)]
//! Acceptance suite for p60.21: first-argument completion for `/help`,
//! `/permissions`, `/copy`, and `/attach`.

use crate::support;

use crossterm::event::{KeyCode, KeyModifiers};
use support::fake_daemon::fake_with_page;
use support::harness::Harness;

async fn started() -> Harness {
    let (factory, daemon) = fake_with_page(0);
    let mut harness = Harness::with_daemon(factory, daemon, 80, 24);
    harness.prime_frame(80, 24);
    harness.run_until_quiet().await;
    harness
}

#[tokio::test(start_paused = true)]
async fn copy_lists_its_choices_and_tab_accepts_one() {
    let mut harness = started().await;
    harness.type_text("/copy ").await;
    harness
        .wait_until("the copy choices", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.text.contains("› message") && frame.text.contains("  code")
            })
        })
        .await;
    harness.press(KeyCode::Tab, KeyModifiers::NONE).await;
    harness
        .wait_until("the accepted message", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.draft == "/copy message ")
        })
        .await;
    // Enter runs the command; the fixture has no assistant message, so the
    // copy path reports its own note instead of a usage error.
    harness.enter().await;
    harness
        .wait_until("the copy note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("No assistant message found"))
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn permissions_lists_its_four_subcommands() {
    let mut harness = started().await;
    harness.type_text("/permissions ").await;
    harness
        .wait_until("the permission subcommands", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.text.contains("› list")
                    && frame.text.contains("  add")
                    && frame.text.contains("  revoke")
                    && frame.text.contains("  suggest")
            })
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn help_argument_completion_runs_the_detail_card() {
    let mut harness = started().await;
    harness.type_text("/help st").await;
    harness
        .wait_until("the status candidate", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("› status"))
        })
        .await;
    harness.press(KeyCode::Tab, KeyModifiers::NONE).await;
    harness
        .wait_until("the accepted command name", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.draft == "/help status ")
        })
        .await;
    harness.enter().await;
    harness
        .wait_until("the status detail", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.panel_open && frame.text.contains("--- help · status "))
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn attach_argument_completion_accepts_a_relative_path() {
    let mut harness = started().await;
    harness.type_text("/attach Car").await;
    harness
        .wait_until("the walked files", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("Cargo.toml"))
        })
        .await;
    harness.press(KeyCode::Tab, KeyModifiers::NONE).await;
    harness
        .wait_until("the accepted path", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.draft.starts_with("/attach Cargo.") && frame.draft.ends_with(' ')
            })
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn help_detail_still_resolves_an_alias() {
    // Aliases are executable though never offered (spec 60.21 §2.2 rule 5).
    let mut harness = started().await;
    harness.type_text("/help clear").await;
    harness.enter().await;
    harness
        .wait_until("the alias detail", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.panel_open && frame.text.contains("--- help · new "))
        })
        .await;
    harness.close_input();
}
