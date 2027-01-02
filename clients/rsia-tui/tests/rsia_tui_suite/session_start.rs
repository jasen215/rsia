#![allow(dead_code, unused_imports)]
//! Startup: fetch the first page over a one-shot client, then attach.

use crate::support;

use support::fake_daemon::{
    fake_ephemeral_without_ui_page, fake_page_timeouts, fake_with_keybindings, fake_with_page,
    fake_without_ui_page, start_against, start_unlisted_against,
};

#[tokio::test]
async fn the_page_path_attaches_at_last_seq_plus_one() {
    let (opened, daemon) = start_against(fake_with_page(7)).await;
    assert_eq!(opened.page.last_seq, 7);
    assert_eq!(daemon.attach_from_seq(), 8);
    assert!(opened.page_available);
}

#[tokio::test]
async fn an_undeclared_page_falls_back_to_replay_from_one() {
    let (opened, daemon) = start_against(fake_without_ui_page()).await;
    assert!(!opened.page_available);
    assert!(opened.replayed_from_one);
    assert_eq!(daemon.attach_from_seq(), 1);
}

#[tokio::test]
async fn a_page_timeout_is_retried_once_then_succeeds() {
    let (opened, daemon) = start_against(fake_page_timeouts(1)).await;
    assert_eq!(daemon.ui_page_requests(), 2);
    assert!(opened.page_available);
}

#[tokio::test]
async fn a_second_page_timeout_falls_back_to_replay_from_one() {
    let (opened, daemon) = start_against(fake_page_timeouts(2)).await;
    assert_eq!(daemon.ui_page_requests(), 2);
    assert!(!opened.page_available);
    assert!(opened.replayed_from_one);
    assert_eq!(daemon.attach_from_seq(), 1);
}

#[tokio::test]
async fn startup_applies_the_config_get_overrides() {
    let (opened, _daemon) = start_against(fake_with_keybindings(serde_json::json!({
        "content": "",
        "version": "v1",
        "tui": {"view.clear": ["alt+l"]}
    })))
    .await;
    assert!(
        opened
            .keybindings
            .iter()
            .any(|row| { row.action == rsia_keymap::ActionId::ViewClear && row.primary })
    );
    assert!(opened.keybindings.iter().any(|row| {
        row.action == rsia_keymap::ActionId::ViewClear
            && row.key
                == rsia_keymap::BindingKey::Chord(rsia_keymap::KeyChord::alt(
                    rsia_keymap::KeyName::Char('l'),
                ))
    }));
}

#[tokio::test]
async fn a_fake_daemon_without_config_get_keeps_the_defaults() {
    let (opened, _daemon) = start_against(support::fake_daemon::fake_with_page(1)).await;
    assert_eq!(opened.keybindings, rsia_keymap::DEFAULT_BINDINGS.to_vec());
    assert_eq!(opened.theme, None);
    assert_eq!(opened.notifications, Some(true));
}

#[tokio::test]
async fn the_config_notification_switch_is_reported() {
    let (opened, _daemon) = start_against(fake_with_keybindings(serde_json::json!({
        "content": "",
        "version": "v1",
        "tui_notifications": false,
    })))
    .await;
    assert_eq!(opened.notifications, Some(false));

    let (opened, _daemon) = start_against(fake_with_keybindings(serde_json::json!({
        "content": "",
        "version": "v1",
    })))
    .await;
    assert_eq!(opened.notifications, Some(true));
}

#[tokio::test]
async fn the_config_theme_is_reported_and_unknown_values_are_ignored() {
    let (opened, _daemon) = start_against(fake_with_keybindings(serde_json::json!({
        "content": "",
        "version": "v1",
        "tui_theme": "dark",
    })))
    .await;
    assert_eq!(opened.theme, Some(rsia_tui::theme::ThemeMode::Dark));

    let (opened, _daemon) = start_against(fake_with_keybindings(serde_json::json!({
        "content": "",
        "version": "v1",
        "tui_theme": "blue",
    })))
    .await;
    assert_eq!(opened.theme, None);
}

#[tokio::test]
async fn an_unlisted_startup_shows_the_ephemeral_workspace_from_the_create_response() {
    let (opened, daemon) = start_unlisted_against(fake_ephemeral_without_ui_page()).await;
    assert!(!opened.page_available);
    assert_eq!(opened.page.workspace_id, daemon.workspace_id());
    assert!(opened.page.workspace_id.is_ephemeral());
}
