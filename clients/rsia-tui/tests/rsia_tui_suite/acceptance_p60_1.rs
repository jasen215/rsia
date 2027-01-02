#![allow(dead_code, unused_imports)]
//! Acceptance suite for p60.1 local slash commands and the Enter dispatch
//! point. Query-backed commands are unavailable until a later task.

use crate::support;

use crossterm::event::{KeyCode, KeyModifiers};
use rsia_protocol::{SessionId, SessionSummary, Timestamp};
use rsia_tui::InputEvent;

#[tokio::test(start_paused = true)]
async fn p252_ac3_unknown_slash_input_is_one_text_turn() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/usr/bin/env").await;
    harness.enter().await;
    harness.wait_for_text_turn(1).await;
    let requests = harness.daemon.turn_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].text, "/usr/bin/env");
    let frame = harness.snapshot().last().cloned().expect("a frame");
    assert_eq!(frame.draft, "");
    assert_eq!(frame.status_note, None, "no unknown-command note");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn p252_ac4_a_known_command_with_extra_arguments_keeps_the_draft_and_sends_no_turn() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/new x").await;
    harness.enter().await;
    harness
        .wait_until("the usage note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("usage: /new"))
        })
        .await;
    let frame = harness.snapshot().last().cloned().expect("a frame");
    assert_eq!(frame.draft, "/new x");
    assert_eq!(frame.draft_cursor, "/new x".len());
    assert!(harness.daemon.turn_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac2_double_slash_literal_is_submitted_as_text() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("//help").await;
    harness.enter().await;
    harness
        .wait_until("the literal turn", |_, daemon| {
            daemon
                .turn_requests()
                .iter()
                .any(|request| request.text == "/help")
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac4_help_without_an_argument_opens_the_shared_panel() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/help").await;
    harness.enter().await;
    harness
        .wait_until("the command help", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.panel_open
                    && frame.text.contains("--- help ")
                    && frame.text.contains("[picker] down picker.next")
            })
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac4_help_detail_resolves_an_alias() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/help clear").await;
    harness.enter().await;
    harness
        .wait_until("the detail panel", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.panel_open
                    && frame.text.contains("--- help · new ")
                    && frame.text.contains("/new (aliases: /clear)")
            })
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac9_todos_opens_the_panel_without_a_request() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    let before = harness.daemon.requests();
    harness.type_text("/todos").await;
    harness.enter().await;
    harness
        .wait_until("the panel", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("No todos"))
        })
        .await;
    let opened = harness.draws();
    // The panel owns the keyboard, so close it before typing again.
    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    harness.type_text("/todos").await;
    harness.enter().await;
    harness
        .wait_until("the second /todos", |frames, _| {
            frames.len() > opened
                && frames
                    .last()
                    .is_some_and(|frame| frame.text.contains("No todos"))
        })
        .await;
    assert_eq!(harness.daemon.requests(), before);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac10_status_opens_the_panel_without_a_request() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 40);
    harness.run_until_quiet().await;
    let before = harness.daemon.requests();
    harness.type_text("/status").await;
    harness.enter().await;
    harness
        .wait_until("the status panel", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.panel_open
                    && frame.text.contains("--- status ")
                    && frame.text.contains("connection attached")
            })
        })
        .await;
    assert_eq!(harness.daemon.requests(), before);
    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    harness.type_text("/status").await;
    harness.enter().await;
    harness
        .wait_until("the reopened panel", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.panel_open
                    && frame.text.contains("--- status ")
                    && frame.text.matches("connection attached").count() == 1
            })
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn config_opens_a_panel_on_success() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 40);
    harness.run_until_quiet().await;
    harness.type_text("/config").await;
    harness.enter().await;
    harness
        .wait_until("the config panel", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.panel_open
                    && frame.text.contains("--- config ")
                    && frame.text.contains("generation")
            })
        })
        .await;
    let frame = harness.snapshot().last().unwrap().clone();
    assert_eq!(
        frame
            .text
            .matches("read-only; use rsia config apply")
            .count(),
        1
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac8_quit_exits_zero_when_idle_and_refuses_an_active_turn() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/quit").await;
    harness.enter().await;
    assert_eq!(harness.wait_exit().await, 0);

    let (factory, daemon) = support::fake_daemon::fake_with_active_turn(0);
    let mut busy = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    busy.run_until_quiet().await;
    busy.type_text("/quit").await;
    busy.press(KeyCode::Enter, KeyModifiers::NONE).await;
    busy.wait_until("the refusal note", |frames, _| {
        frames
            .last()
            .is_some_and(|frame| frame.text.contains("cancel the current turn first"))
    })
    .await;
    assert_eq!(busy.snapshot().last().unwrap().draft, "/quit");
    assert!(busy.is_running());
    busy.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac7_resume_lists_sessions_and_escape_does_not_switch() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let current = daemon.session_id();
    let other = SessionId::new();
    let workspace = daemon.workspace_id();
    let agent_id = daemon.agent_id();
    let daemon = daemon.with_sessions(vec![
        SessionSummary {
            session_id: current,
            agent_id: agent_id.clone(),
            workspace_id: workspace.to_string(),
            created_at: Timestamp::from_millis(0),
            last_seq: 0,
            turn_count: 2,
            archived: false,
            origin: None,
            security_profile: None,
        },
        SessionSummary {
            session_id: other,
            agent_id,
            workspace_id: workspace.to_string(),
            created_at: Timestamp::from_millis(0),
            last_seq: 0,
            turn_count: 5,
            archived: false,
            origin: None,
            security_profile: None,
        },
    ]);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 30);
    harness.run_until_quiet().await;
    harness.type_text("/resume").await;
    harness.enter().await;
    harness
        .wait_until("the picker", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.text.contains("sessions") && frame.text.contains("2 turns")
            })
        })
        .await;
    let before_escape = harness.draws();
    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness
        .wait_until("the closed picker", |frames, _| {
            frames.len() > before_escape
                && frames
                    .last()
                    .is_some_and(|frame| !frame.text.contains("sessions"))
        })
        .await;
    assert_eq!(harness.daemon.attach_requests(), 1);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac7_accepting_the_current_session_closes_without_a_second_attach() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let summary = SessionSummary {
        session_id: daemon.session_id(),
        agent_id: daemon.agent_id(),
        workspace_id: daemon.workspace_id().to_string(),
        created_at: Timestamp::from_millis(0),
        last_seq: 0,
        turn_count: 2,
        archived: false,
        origin: None,
        security_profile: None,
    };
    let daemon = daemon.with_sessions(vec![summary]);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 30);
    harness.run_until_quiet().await;
    harness.type_text("/resume").await;
    harness.enter().await;
    harness
        .wait_until("the picker", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("[current]"))
        })
        .await;
    harness.enter().await;
    harness
        .wait_until("the closed picker", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| !frame.text.contains("sessions"))
        })
        .await;
    assert_eq!(harness.daemon.attach_requests(), 1);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac7_load_more_retries_a_failed_page_and_appends_the_next() {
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
    let daemon = daemon
        .with_sessions(vec![
            summary(current, 2),
            summary(SessionId::new(), 5),
            summary(SessionId::new(), 7),
        ])
        .with_session_page(1)
        .with_session_list_failure(2);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 30);
    harness.run_until_quiet().await;
    harness.type_text("/resume").await;
    harness.enter().await;
    harness
        .wait_until("the first page", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.text.contains("2 turns") && frame.text.contains("load more")
            })
        })
        .await;

    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness
        .wait_until("the failed second page", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("load more failed"))
        })
        .await;
    assert!(
        harness.last_frame().contains("sessions"),
        "a failed page must keep the picker open"
    );
    assert_eq!(harness.daemon.session_list_requests(), 2);

    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness
        .wait_until("the appended second page", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("5 turns"))
        })
        .await;
    assert_eq!(harness.daemon.session_list_requests(), 3);
    assert_eq!(
        harness
            .snapshot()
            .last()
            .and_then(|frame| frame.status_note.clone()),
        None,
        "a successful page clears the paging note"
    );

    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness
        .wait_until("the appended last page", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.text.contains("7 turns") && !frame.text.contains("load more")
            })
        })
        .await;
    assert_eq!(harness.daemon.session_list_requests(), 4);
    let params = harness
        .daemon
        .last_session_list_params()
        .expect("the last list request");
    assert_eq!(params["cursor"], "2");
    assert_eq!(params["include_archived"], false);
    assert_eq!(params["agent_id"], agent_id.to_string());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac16_tab_completion_extends_the_token_without_submitting() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/re").await;
    // Spec 61.4 removed the inline completion hint; 61.5 owns the overlay.
    harness.press(KeyCode::Tab, KeyModifiers::NONE).await;
    harness
        .wait_until("the extended token", |frames, _| {
            frames.last().is_some_and(|frame| frame.draft == "/resume")
        })
        .await;
    assert!(harness.daemon.turn_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac13_quit_exits_when_idle() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/quit").await;
    harness.enter().await;
    let code = harness.wait_exit().await;
    assert_eq!(code, 0);
}

#[tokio::test(start_paused = true)]
async fn ac13_quit_is_unreachable_while_an_approval_is_open() {
    let mut harness = support::harness::Harness::approval(80, 24);
    harness.push(InputEvent::Resize(80, 24));
    harness.run_until_draw().await;
    harness.type_text("/quit").await;
    harness.enter().await;
    harness.run_until_quiet().await;
    assert!(harness.is_running());
    // `/quit` is swallowed, but Enter now activates the focused `allow once`
    // (60.16); it still never reaches the command layer.
    assert_eq!(harness.daemon.approval_requests(), 1);
    assert_eq!(harness.snapshot().last().unwrap().draft, "");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac15_disconnected_query_commands_show_a_note_and_keep_the_session() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_config_status_error(rsia_protocol::ErrorCode::NotImplemented);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/config").await;
    harness.enter().await;
    harness
        .wait_until("the unavailable note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("config status unavailable"))
        })
        .await;
    assert_eq!(
        harness.snapshot().last().unwrap().page.session_id,
        harness.last_page().unwrap().session_id
    );
    harness.close_input();
}
