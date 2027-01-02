#![allow(dead_code, unused_imports)]
//! Session switching: `/new`, the two-connection window, and draft rules.

use crate::support;

use std::time::Duration;

use crossterm::event::{KeyCode, KeyModifiers};
use rsia_protocol::{AgentId, SessionId, SessionSummary, Timestamp, WorkspaceId};
use rsia_tui::ResumeStatus;

fn alternating_sessions(
    agent_id: &AgentId,
    current: SessionId,
    current_workspace: &WorkspaceId,
    alternate: SessionId,
    alternate_workspace: &WorkspaceId,
) -> Vec<SessionSummary> {
    let summary = |session_id, workspace: &WorkspaceId, turn_count| SessionSummary {
        session_id,
        agent_id: agent_id.clone(),
        workspace_id: workspace.to_string(),
        created_at: Timestamp::from_millis(0),
        last_seq: 0,
        turn_count,
        archived: false,
        origin: None,
        security_profile: None,
    };
    vec![
        summary(current, current_workspace, 2),
        summary(alternate, alternate_workspace, 5),
    ]
}

async fn resume_to_alternate(harness: &mut support::harness::Harness, alternate: SessionId) {
    harness.type_text("/resume").await;
    harness.enter().await;
    harness
        .wait_until("the picker", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.text.contains("2 turns") && frame.text.contains("5 turns")
            })
        })
        .await;
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.enter().await;
    harness
        .wait_until("the switched session", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.session_id == alternate)
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn ac5_new_creates_once_with_the_current_agent_and_workspace() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let agent_id = daemon.agent_id();
    let workspace_id = daemon.workspace_id();
    let daemon = daemon.with_created_session();
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/new").await;
    harness.enter().await;
    let created = harness
        .daemon
        .created_session_id()
        .expect("the created session id");
    harness
        .wait_until("the switched session", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.page.session_id == created && frame.status_note.is_none()
            })
        })
        .await;
    let creates = harness.daemon.create_requests();
    assert_eq!(creates.len(), 1);
    assert!(
        creates[0]["client_env"]["path"].is_string(),
        "{}",
        creates[0]
    );
    assert!(creates[0].get("cwd").is_none());
    assert!(creates[0].get("preset_id").is_none());
    assert_eq!(
        creates[0]
            .get("agent_id")
            .and_then(serde_json::Value::as_str),
        Some(agent_id.to_string().as_str())
    );
    assert_eq!(
        creates[0]
            .get("workspace_id")
            .and_then(serde_json::Value::as_str),
        Some(workspace_id.to_string().as_str())
    );
    assert_eq!(harness.daemon.attach_requests(), 2); // startup attach plus the switch attach
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac6_new_after_a_cross_workspace_resume_uses_the_session_workspace_and_no_cwd() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let current = daemon.session_id();
    let agent_id = daemon.agent_id();
    let current_workspace = daemon.workspace_id();
    let alternate = SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1G").expect("fixture session id");
    let alternate_workspace = WorkspaceId::parse("workspace-b").expect("fixture workspace id");
    let daemon = daemon
        .with_sessions(alternating_sessions(
            &agent_id,
            current,
            &current_workspace,
            alternate,
            &alternate_workspace,
        ))
        .with_created_session();
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 30);
    harness.run_until_quiet().await;

    resume_to_alternate(&mut harness, alternate).await;

    harness.type_text("/new").await;
    harness.enter().await;
    harness
        .wait_until("the new session create", |_, daemon| {
            daemon.create_requests().len() == 1
        })
        .await;

    let creates = harness.daemon.create_requests();
    assert_eq!(creates.len(), 1);
    assert!(creates[0].get("cwd").is_none());
    assert_eq!(
        creates[0]
            .get("workspace_id")
            .and_then(serde_json::Value::as_str),
        Some(alternate_workspace.to_string().as_str())
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac6_new_is_refused_during_an_active_turn_without_a_request() {
    let (factory, daemon) = support::fake_daemon::fake_with_active_turn(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/new").await;
    harness.enter().await;
    harness
        .wait_until("the refusal", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("cancel the current turn first"))
        })
        .await;
    assert!(harness.daemon.create_requests().is_empty());
    assert_eq!(
        harness.snapshot().last().unwrap().page.session_id,
        harness.last_page().unwrap().session_id
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac8_a_switch_keeps_the_client_identity() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_created_session();
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/new").await;
    harness.enter().await;
    harness
        .wait_until("the first switched session", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.session_id.to_string().starts_with("01JCE7Y8"))
        })
        .await;

    harness.type_text("/new").await;
    harness.enter().await;
    harness
        .wait_until("the second create", |_, daemon| {
            daemon.create_requests().len() == 2
        })
        .await;

    let creates = harness.daemon.create_requests();
    assert_eq!(creates.len(), 2);
    let first = creates[0]
        .get("client_id")
        .and_then(serde_json::Value::as_str)
        .expect("the first create carries a client id");
    let second = creates[1]
        .get("client_id")
        .and_then(serde_json::Value::as_str)
        .expect("the second create carries a client id");
    assert_eq!(second, first, "a switch keeps the session client identity");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac6_new_and_resume_are_refused_while_a_replay_is_active() {
    for command in ["/new", "/resume"] {
        let (factory, daemon) = support::fake_daemon::fake_replay_stuck();
        let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
        harness
            .wait_until("the replay start", |frames, _| {
                frames
                    .last()
                    .is_some_and(|frame| frame.text.contains("replaying"))
            })
            .await;
        harness.type_text(command).await;
        harness.enter().await;
        harness
            .wait_until("the replay refusal", |frames, _| {
                frames
                    .last()
                    .is_some_and(|frame| frame.text.contains("wait for the replay to finish"))
            })
            .await;
        assert_eq!(harness.snapshot().last().unwrap().draft, command);
        assert!(harness.daemon.create_requests().is_empty());
        assert_eq!(harness.daemon.session_list_requests(), 0);
        harness.close_input();
    }
}

#[tokio::test(start_paused = true)]
async fn ac8_a_switch_keeps_history_and_clears_local_view_state() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_created_session();
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    // Open a panel, then close it: the switch must clear any local view layer
    // without losing the prompt history.
    harness.type_text("/help").await;
    harness.enter().await;
    harness
        .wait_until("the help panel", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.panel_open && frame.text.contains("--- help"))
        })
        .await;
    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness
        .wait_until("the help panel closed", |frames, _| {
            frames.last().is_some_and(|frame| !frame.panel_open)
        })
        .await;
    harness.type_text("/new").await;
    harness.enter().await;
    harness
        .wait_until("the switched session", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.page.session_id.to_string().starts_with("01JCE7Y8")
                    && !frame.panel_open
                    && !frame.text.contains("--- help")
                    && !frame.text.contains("connection attached")
            })
        })
        .await;
    harness.press(KeyCode::Up, KeyModifiers::NONE).await;
    harness
        .wait_until("history", |frames, _| {
            frames.last().is_some_and(|frame| frame.draft == "/new")
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac8_a_failed_switch_keeps_the_old_session_and_draft() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_created_session_failing_attach();
    let current = daemon.session_id();
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/new").await;
    harness.enter().await;
    harness
        .wait_until("the failure note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("created but switch"))
        })
        .await;
    let frame = harness.snapshot().last().unwrap().clone();
    assert_eq!(frame.draft, "/new");
    assert_eq!(
        frame.page.session_id,
        harness.last_page().unwrap().session_id
    );

    // The old connection is still the live one, not a dead actor behind a
    // preserved page.
    assert!(matches!(frame.connection, ResumeStatus::Attached));
    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness.type_text("/status").await;
    harness.enter().await;
    harness
        .wait_until("the old session status card", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.text.contains("connection attached")
                    && frame.text.contains(&current.to_string())
            })
        })
        .await;
    tokio::time::advance(Duration::from_secs(10)).await;
    harness.run_until_quiet().await;
    assert_eq!(
        harness
            .snapshot()
            .last()
            .and_then(|frame| frame.status_note.clone()),
        None,
        "an error note expires after 10s"
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac8_accepting_the_picker_switches_to_the_listed_session() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let current = daemon.session_id();
    let agent_id = daemon.agent_id();
    let current_workspace = daemon.workspace_id();
    let alternate = SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1G").expect("fixture session id");
    let alternate_workspace = WorkspaceId::parse("workspace-b").expect("fixture workspace id");
    let daemon = daemon.with_sessions(alternating_sessions(
        &agent_id,
        current,
        &current_workspace,
        alternate,
        &alternate_workspace,
    ));
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 30);
    harness.run_until_quiet().await;
    resume_to_alternate(&mut harness, alternate).await;
    let frame = harness.snapshot().last().unwrap().clone();
    assert_eq!(frame.page.workspace_id, alternate_workspace);
    assert_eq!(harness.daemon.attach_requests(), 2);
    harness
        .wait_until("the old connection close", |_, daemon| {
            daemon.closed_attachments() >= 1
        })
        .await;
    assert_eq!(harness.daemon.closed_attachments(), 1);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac8_a_failed_picker_switch_names_the_failure_without_creating() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let current = daemon.session_id();
    let agent_id = daemon.agent_id();
    let workspace = daemon.workspace_id();
    let alternate = SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1G").expect("fixture session id");
    let summary = |session_id, turn_count| SessionSummary {
        session_id,
        agent_id: agent_id.clone(),
        workspace_id: workspace.to_string(),
        created_at: Timestamp::from_millis(0),
        last_seq: 0,
        turn_count,
        archived: false,
        origin: None,
        security_profile: None,
    };
    let daemon = daemon
        .with_sessions(vec![summary(current, 2), summary(alternate, 5)])
        .with_failing_attach(alternate);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 30);
    harness.run_until_quiet().await;
    harness.type_text("/resume").await;
    harness.enter().await;
    harness
        .wait_until("the picker", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.text.contains("2 turns") && frame.text.contains("5 turns")
            })
        })
        .await;
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.enter().await;
    harness
        .wait_until("the failure note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("switch failed"))
        })
        .await;
    let frame = harness.snapshot().last().unwrap().clone();
    assert_eq!(frame.page.session_id, current);
    assert!(matches!(frame.connection, ResumeStatus::Attached));
    assert!(harness.daemon.create_requests().is_empty());
    assert_eq!(harness.daemon.attach_requests(), 2);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac8_a_switch_takes_the_workspace_from_the_page() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let current = daemon.session_id();
    let agent_id = daemon.agent_id();
    let page_workspace = daemon.workspace_id();
    let alternate = SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1G").expect("fixture session id");
    let summary = |session_id, turn_count| SessionSummary {
        session_id,
        agent_id: agent_id.clone(),
        // Deliberately not a valid workspace id: the picker must not parse
        // it, and the switch reads the workspace from the fetched page.
        workspace_id: "summary workspace".to_string(),
        created_at: Timestamp::from_millis(0),
        last_seq: 0,
        turn_count,
        archived: false,
        origin: None,
        security_profile: None,
    };
    let daemon = daemon.with_sessions(vec![summary(current, 2), summary(alternate, 5)]);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 30);
    harness.run_until_quiet().await;
    harness.type_text("/resume").await;
    harness.enter().await;
    harness
        .wait_until("the picker", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.text.contains("2 turns") && frame.text.contains("5 turns")
            })
        })
        .await;
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.enter().await;
    harness
        .wait_until("the switched session", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.session_id == alternate)
        })
        .await;
    let frame = harness.snapshot().last().unwrap().clone();
    assert_eq!(frame.page.workspace_id, page_workspace);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn the_resume_panel_has_a_rule_title_and_hint() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let current = daemon.session_id();
    let agent_id = daemon.agent_id();
    let workspace = daemon.workspace_id().to_string();
    let summary = |session_id, turn_count| SessionSummary {
        session_id,
        agent_id: agent_id.clone(),
        workspace_id: workspace.clone(),
        created_at: Timestamp::from_millis(0),
        last_seq: 0,
        turn_count,
        archived: false,
        origin: None,
        security_profile: None,
    };
    let daemon = daemon.with_sessions(vec![summary(current, 2), summary(SessionId::new(), 5)]);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 30);
    harness.run_until_quiet().await;
    harness.type_text("/resume").await;
    harness.enter().await;
    harness
        .wait_until("the resume panel", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.picker_open
                    && frame.text.contains("--- sessions ")
                    && frame.text.contains("› ")
                    && frame
                        .text
                        .contains("up/down move · Enter select · Esc close")
            })
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac13_quit_is_refused_during_an_active_turn() {
    let (factory, daemon) = support::fake_daemon::fake_with_active_turn(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/quit").await;
    harness.enter().await;
    harness
        .wait_until("the refusal", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("cancel the current turn first"))
        })
        .await;
    assert!(!harness.is_finished());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac3_new_carries_the_current_session_security_profile() {
    let (factory, daemon) = support::fake_daemon::fake_with_security_profile("read-only");
    let daemon = daemon.with_created_session();
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/new").await;
    harness.enter().await;
    let created = harness
        .daemon
        .created_session_id()
        .expect("the created session id");
    harness
        .wait_until("the switched session", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.page.session_id == created && frame.status_note.is_none()
            })
        })
        .await;
    let creates = harness.daemon.create_requests();
    assert_eq!(creates.len(), 1);
    assert_eq!(creates[0]["security_profile"], "read-only");
}

#[tokio::test(start_paused = true)]
async fn a_switch_does_not_inherit_the_previous_offset() {
    let (factory, daemon) = support::fake_daemon::fake_with_page_text(&support::tall_page_text());
    let daemon = daemon
        .with_created_session()
        .with_created_page_text(&support::tall_page_text());
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;

    harness.push(rsia_tui::InputEvent::Scroll(60));
    let target = harness.draws() + 1;
    harness.run_until_draws(target).await;
    let scrolled = rsia_tui::last_frame_geometry().expect("geometry");
    assert!(
        scrolled.first_visible_row > 0,
        "the fixture must scroll away from the newest output"
    );

    harness.type_text("/new").await;
    harness.enter().await;
    let created = harness
        .daemon
        .created_session_id()
        .expect("the created session id");
    harness
        .wait_until("the switched session page", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.page.session_id == created && frame.page.nodes.len() == 1
            })
        })
        .await;
    harness.run_until_quiet().await;

    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    assert_eq!(
        geometry.first_visible_row + usize::from(geometry.area.height),
        geometry.rows.len(),
        "a switched session starts at its newest output, not the old offset"
    );
    harness.close_input();
}
