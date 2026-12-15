#![allow(dead_code, unused_imports)]
//! `/write-auth` reads the current workspace write authorization and writes it
//! through `workspace.write_authorization` (spec 250).

mod support;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use rsia_keymap::{Action, resolve};
use rsia_protocol::{WorkspaceTrust, WorkspaceWriteAuthorizationView};
use rsia_tui::view::WriteAuthChoice;
use rsia_tui::view::panel::{self, PanelKind};
use rsia_tui::{chord_for, context};
use serde_json::json;
use support::fake_daemon::{
    fake_with_workspace_trust, fake_with_write_authorization,
    fake_with_write_authorization_failure, fake_with_write_authorization_status_failure,
};
use support::harness::Harness;

fn status(outcome: &str, reason: Option<&str>) -> WorkspaceWriteAuthorizationView {
    WorkspaceWriteAuthorizationView {
        workspace_write: outcome.to_string(),
        scope: "workspace-write".to_string(),
        lifetime: None,
        expires_at: None,
        authorization_id: None,
        reason: reason.map(str::to_string),
    }
}

/// Runs `/write-auth` and waits for its picker.
async fn open_write_auth(harness: &mut Harness) {
    harness.run_until_quiet().await;
    harness.type_text("/write-auth").await;
    harness.enter().await;
    harness
        .wait_until("the write authorization picker", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.panel_kind == Some(PanelKind::WriteAuth))
        })
        .await;
}

#[test]
fn write_auth_shows_three_choices_and_uses_the_picker_layer() {
    let mut view = support::view();
    assert!(view.show_write_auth_prompt("workspace-a", &status("not_configured", None)));
    assert_eq!(view.panel.kind, PanelKind::WriteAuth);
    assert_eq!(
        view.panel.write_auth_choice,
        Some(WriteAuthChoice::AllowSession)
    );
    assert_eq!(
        view.panel.lines,
        [
            "allow this session".to_string(),
            "allow this workspace for 7 days".to_string(),
            "revoke".to_string(),
        ]
    );

    view.panel.write_auth_next();
    assert_eq!(
        view.panel.write_auth_choice,
        Some(WriteAuthChoice::AllowWorkspace)
    );
    view.panel.write_auth_next();
    assert_eq!(view.panel.write_auth_choice, Some(WriteAuthChoice::Revoke));
    view.panel.write_auth_next();
    assert_eq!(view.panel.write_auth_choice, Some(WriteAuthChoice::Revoke));
    view.panel.write_auth_previous();
    assert_eq!(
        view.panel.write_auth_choice,
        Some(WriteAuthChoice::AllowWorkspace)
    );

    let text = support::frame_text(&view, 100, 30);
    for needle in [
        "workspace write · workspace-a · not_configured",
        "› allow this workspace for 7 days",
        "this does not trust project instructions or skills",
        "this does not open writes outside the workspace, network, credentials, or danger",
        "Enter select",
    ] {
        assert!(text.contains(needle), "{needle:?} missing from:\n{text}");
    }

    let ctx = context(&view, false);
    assert!(ctx.picker_open, "the panel owns input");
    assert!(!ctx.panel_info, "the write authorization panel is a picker");
    let chord = chord_for(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)).unwrap();
    assert_eq!(resolve(&chord, &ctx), Some(Action::PickerAccept));

    view.panel.close();
    assert_eq!(view.panel.write_auth_choice, None);
}

#[tokio::test(start_paused = true)]
async fn choosing_allow_session_sends_a_session_grant_and_reports_it() {
    let (factory, daemon) = fake_with_workspace_trust(WorkspaceTrust::Trusted);
    let mut harness = Harness::with_daemon(factory, daemon, 120, 30);
    open_write_auth(&mut harness).await;
    let session_id = harness.last_page().expect("a page").session_id.to_string();

    harness.enter().await;
    harness
        .wait_until("the session grant request", |_, daemon| {
            daemon
                .write_authorization_requests()
                .iter()
                .any(|request| request["action"] == "grant")
        })
        .await;

    let requests = harness.daemon.write_authorization_requests();
    let status = requests
        .iter()
        .find(|request| request["action"] == "status")
        .expect("the status read");
    assert_eq!(status["handle"], "workspace-a");
    assert!(status.get("session_id").is_none());

    let grant = requests
        .iter()
        .find(|request| request["action"] == "grant")
        .expect("the session grant");
    assert_eq!(grant["handle"], "workspace-a");
    assert_eq!(grant["session_id"], session_id);
    assert_eq!(grant["lifetime"], "session");
    assert!(grant.get("expires_in_seconds").is_none());

    harness
        .wait_until("the applied grant note", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame
                    .text
                    .contains("workspace write: authorized (applies from this turn)")
            })
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn choosing_allow_workspace_sends_a_seven_day_workspace_grant() {
    let (factory, daemon) = fake_with_workspace_trust(WorkspaceTrust::Trusted);
    let mut harness = Harness::with_daemon(factory, daemon, 120, 30);
    open_write_auth(&mut harness).await;

    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.enter().await;
    harness
        .wait_until("the workspace grant request", |_, daemon| {
            daemon
                .write_authorization_requests()
                .iter()
                .any(|request| request["action"] == "grant")
        })
        .await;

    let requests = harness.daemon.write_authorization_requests();
    let grant = requests
        .iter()
        .find(|request| request["action"] == "grant")
        .expect("the workspace grant");
    assert_eq!(grant["handle"], "workspace-a");
    assert_eq!(grant["lifetime"], "workspace");
    assert_eq!(grant["expires_in_seconds"], 604_800);
    assert!(grant.get("session_id").is_none());

    harness
        .wait_until("the applied grant note", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame
                    .text
                    .contains("workspace write: authorized (applies from this turn)")
            })
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn choosing_revoke_sends_a_workspace_revoke() {
    let (factory, daemon) = fake_with_workspace_trust(WorkspaceTrust::Trusted);
    let mut harness = Harness::with_daemon(factory, daemon, 120, 30);
    open_write_auth(&mut harness).await;

    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.enter().await;
    harness
        .wait_until("the revoke request", |_, daemon| {
            daemon
                .write_authorization_requests()
                .iter()
                .any(|request| request["action"] == "revoke")
        })
        .await;

    let requests = harness.daemon.write_authorization_requests();
    let revoke = requests
        .iter()
        .find(|request| request["action"] == "revoke")
        .expect("the workspace revoke");
    assert_eq!(revoke["handle"], "workspace-a");
    assert_eq!(revoke["lifetime"], "workspace");
    assert!(revoke.get("expires_in_seconds").is_none());
    assert!(revoke.get("session_id").is_none());

    harness
        .wait_until("the revoked note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("workspace write: revoked"))
        })
        .await;
    assert!(
        !harness.frames_contain("workspace write: not_configured"),
        "a successful revoke must name the revoke, not the empty store"
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_failed_status_read_reports_the_error_and_opens_nothing() {
    let (factory, daemon) = fake_with_write_authorization_status_failure();
    let mut harness = Harness::with_daemon(factory, daemon, 120, 30);
    harness.run_until_quiet().await;
    harness.type_text("/write-auth").await;
    harness.enter().await;
    harness
        .wait_until("the status read failure note", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame
                    .text
                    .contains("workspace write authorization read failed: server error")
            })
        })
        .await;
    let frames = harness.snapshot();
    let last = frames.last().expect("a frame");
    assert_eq!(last.panel_kind, None, "a failed read must not open a panel");
    assert!(
        last.text
            .contains("workspace write authorization read failed: server error")
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_forbidden_response_reports_failure_and_no_success() {
    let (factory, daemon) = fake_with_write_authorization_failure();
    let mut harness = Harness::with_daemon(factory, daemon, 120, 30);
    open_write_auth(&mut harness).await;

    harness.enter().await;
    harness
        .wait_until("the failed update note", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame
                    .text
                    .contains("workspace write authorization update failed")
            })
        })
        .await;
    assert!(
        !harness.frames_contain("workspace write: authorized"),
        "a failed update must not claim the write is authorized"
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_unavailable_status_still_opens_with_the_reason() {
    let (factory, daemon) = fake_with_write_authorization(json!({
        "workspace_write": "unavailable",
        "scope": "workspace-write",
        "reason": "authorization store unreadable",
    }));
    let mut harness = Harness::with_daemon(factory, daemon, 120, 30);
    open_write_auth(&mut harness).await;

    let text = harness.last_frame();
    assert!(text.contains("unavailable"), "{text}");
    assert!(text.contains("authorization store unreadable"), "{text}");
    assert_eq!(harness.daemon.write_authorization_requests().len(), 1);
    harness.close_input();
}

#[test]
fn the_write_auth_panel_cannot_open_below_three_content_rows() {
    let mut view = support::view();
    panel::record_content_height(2);
    assert!(!view.show_write_auth_prompt("workspace-a", &status("not_configured", None)));
    assert!(!view.panel.open);
    assert_eq!(view.panel.write_auth_choice, None);
    view.panel.close();
    panel::record_content_height(u16::MAX);
}

#[test]
fn the_write_auth_panel_never_clips_the_three_choices_for_its_notes() {
    let mut view = support::view();
    panel::record_content_height(9);

    // A 9-row terminal caps the panel at 5 rows: two notes plus the title,
    // hint, and three choices need 7, so the prompt must stay shut.
    panel::record_terminal_height(9);
    assert!(!view.show_write_auth_prompt("workspace-a", &status("not_configured", None)));
    assert!(!view.panel.open);
    assert!(!view.show_write_auth_prompt(
        "workspace-a",
        &status("unavailable", Some("store unreadable"))
    ));
    assert!(!view.panel.open);

    // A 12-row terminal reaches the 7-row cap, so the two disclaimers and all
    // three choices show together; the extra reason row still does not fit.
    panel::record_terminal_height(12);
    assert!(view.show_write_auth_prompt("workspace-a", &status("not_configured", None)));
    let text = support::frame_text(&view, 100, 12);
    for choice in [
        "allow this session",
        "allow this workspace for 7 days",
        "revoke",
    ] {
        assert!(text.contains(choice), "{choice:?} missing from:\n{text}");
    }
    assert!(!view.show_write_auth_prompt(
        "workspace-a",
        &status("unavailable", Some("store unreadable"))
    ));

    panel::record_terminal_height(u16::MAX);
    panel::record_content_height(u16::MAX);
}
