#![allow(dead_code, unused_imports)]
//! Acceptance suite for p60.22: startup resolution, config theme, and /theme.

use crate::support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rsia_tui::theme::{BackgroundProbe, ThemeMode};
use support::fake_daemon::fake_with_keybindings;
use support::harness::Harness;

struct Probe {
    calls: AtomicUsize,
    result: Option<(u8, u8, u8)>,
}

impl Probe {
    fn new(result: Option<(u8, u8, u8)>) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            result,
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl BackgroundProbe for Probe {
    fn background(&self) -> Option<(u8, u8, u8)> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.result
    }
}

#[tokio::test(start_paused = true)]
async fn an_explicit_theme_skips_detection() {
    let probe = Probe::new(Some((0, 0, 0)));
    let (factory, daemon) =
        fake_with_keybindings(serde_json::json!({"content": "", "version": "v1"}));
    let mut harness = Harness::with_theme(
        factory,
        daemon,
        80,
        24,
        Some(ThemeMode::Light),
        Some(probe.clone() as Arc<dyn BackgroundProbe>),
    );
    harness.prime_frame(80, 24);
    harness.run_until_quiet().await;
    assert_eq!(probe.calls(), 0);
    assert_eq!(last(&harness).theme.mode, ThemeMode::Light);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn the_detected_theme_is_used_when_nothing_is_explicit() {
    let probe = Probe::new(Some((0, 0, 0)));
    let (factory, daemon) =
        fake_with_keybindings(serde_json::json!({"content": "", "version": "v1"}));
    let mut harness = Harness::with_theme(
        factory,
        daemon,
        80,
        24,
        None,
        Some(probe.clone() as Arc<dyn BackgroundProbe>),
    );
    harness.prime_frame(80, 24);
    harness.run_until_quiet().await;
    assert_eq!(probe.calls(), 1);
    assert_eq!(last(&harness).theme.mode, ThemeMode::Dark);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn config_theme_does_not_overwrite_an_explicit_theme() {
    let (factory, daemon) = fake_with_keybindings(serde_json::json!({
        "content": "", "version": "v1", "tui_theme": "dark",
    }));
    let mut harness = Harness::with_theme(factory, daemon, 80, 24, Some(ThemeMode::Light), None);
    harness.prime_frame(80, 24);
    harness.run_until_quiet().await;
    assert_eq!(last(&harness).theme.mode, ThemeMode::Light);
    harness.close_input();
}

fn last(harness: &Harness) -> support::harness::Recorded {
    harness.snapshot().last().cloned().expect("a frame")
}

#[tokio::test(start_paused = true)]
async fn config_theme_applies_when_nothing_is_explicit() {
    let (factory, daemon) = fake_with_keybindings(serde_json::json!({
        "content": "", "version": "v1", "tui_theme": "dark",
    }));
    let mut harness = Harness::with_theme(factory, daemon, 80, 24, None, None);
    harness.run_until_quiet().await;
    let frames = harness.snapshot();
    assert_eq!(frames.len(), 1, "the config theme change forces one frame");
    assert_eq!(frames[0].mode, rsia_tui::DrawMode::Full);
    assert_eq!(frames[0].theme.mode, ThemeMode::Dark);
    harness.type_text("/theme").await;
    harness.enter().await;
    harness
        .wait_until("the configured choice", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame
                    .text
                    .contains("theme: dark (resolved: dark) · set with [tui] theme")
            })
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_unchanged_config_theme_adds_no_frame() {
    let (factory, daemon) = fake_with_keybindings(serde_json::json!({
        "content": "", "version": "v1", "tui_theme": "light",
    }));
    // Transient count failures publish no notice, so no top-bar frame can
    // hide the unchanged-theme result.
    let daemon = daemon.with_quiet_counts();
    let mut harness = Harness::with_theme(factory, daemon, 80, 24, None, None);
    harness.run_until_quiet().await;
    assert!(
        harness.snapshot().is_empty(),
        "an unchanged config theme must not force a redraw"
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn theme_dark_switches_and_redraws_the_whole_frame() {
    let (factory, daemon) =
        fake_with_keybindings(serde_json::json!({"content": "", "version": "v1"}));
    let mut harness = Harness::with_theme(factory, daemon, 80, 24, None, None);
    harness.prime_frame(80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/theme dark").await;
    harness.enter().await;
    harness
        .wait_until("the dark frame", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.mode == rsia_tui::DrawMode::Full && frame.theme.mode == ThemeMode::Dark
            })
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn theme_auto_returns_to_the_detected_mode() {
    let probe = Probe::new(Some((0, 0, 0)));
    let (factory, daemon) =
        fake_with_keybindings(serde_json::json!({"content": "", "version": "v1"}));
    let mut harness = Harness::with_theme(
        factory,
        daemon,
        80,
        24,
        None,
        Some(probe as Arc<dyn BackgroundProbe>),
    );
    harness.prime_frame(80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/theme light").await;
    harness.enter().await;
    harness
        .wait_until("light", |frames, _| {
            frames
                .last()
                .is_some_and(|f| f.theme.mode == ThemeMode::Light)
        })
        .await;
    harness.type_text("/theme auto").await;
    harness.enter().await;
    harness
        .wait_until("auto", |frames, _| {
            frames
                .last()
                .is_some_and(|f| f.theme.mode == ThemeMode::Dark)
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_invalid_theme_keeps_the_mode_and_reports_usage() {
    let (factory, daemon) =
        fake_with_keybindings(serde_json::json!({"content": "", "version": "v1"}));
    let mut harness = Harness::with_theme(factory, daemon, 80, 24, None, None);
    harness.prime_frame(80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/theme blue").await;
    harness.enter().await;
    harness
        .wait_until("the usage note", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.text.contains("usage: /theme [auto|dark|light]")
                    && frame.theme.mode == ThemeMode::Light
            })
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_session_switch_keeps_the_process_theme() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_created_session();
    let mut harness = Harness::with_theme(factory, daemon, 80, 24, Some(ThemeMode::Dark), None);
    harness.prime_frame(80, 24);
    harness.run_until_quiet().await;
    let created = {
        harness.type_text("/new").await;
        harness.enter().await;
        harness
            .daemon
            .created_session_id()
            .expect("a created session")
    };
    harness
        .wait_until("the switched session", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.page.session_id == created && frame.theme.mode == ThemeMode::Dark
            })
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn theme_without_an_argument_reports_the_current_choice() {
    let (factory, daemon) =
        fake_with_keybindings(serde_json::json!({"content": "", "version": "v1"}));
    let mut harness = Harness::with_theme(factory, daemon, 80, 24, None, None);
    harness.prime_frame(80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/theme").await;
    harness.enter().await;
    harness
        .wait_until("the theme note", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame
                    .text
                    .contains("theme: auto (resolved: light) · set with [tui] theme")
            })
        })
        .await;
    harness.close_input();
}
