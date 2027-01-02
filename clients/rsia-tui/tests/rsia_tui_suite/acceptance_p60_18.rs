#![allow(dead_code, unused_imports)]
//! Acceptance suite for the unified panel contract (spec 60.18, AC-1..AC-11).
//!
//! Each test names the AC it proves. Pure view and frame invariants run
//! directly through `TuiView` and `render_buffer`; the async cases drive the
//! real interactive loop against the in-process fake daemon. Time is always
//! `start_paused`, and every wait is conditional, never a real sleep.

use crate::support;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use rsia_keymap::{Action, DEFAULT_BINDINGS};
use rsia_protocol::{ApprovalId, Cursor, NotificationEnvelope, Page};
use rsia_tui::stream::EventQueue;
use rsia_tui::view::panel::{PanelContent, PanelKind, title_rule};
use rsia_tui::{TuiView, ViewEffect, apply_view_action, chord_for, context};
use support::fake_daemon::{FakeDaemon, fake_with_page};
use support::harness::Harness;
use tokio::sync::mpsc;

// -- Fixtures --------------------------------------------------------------

/// A harness whose session events the test can inject after a layer opens.
fn injectable(
    daemon: (rsia_tui::SessionFactory, FakeDaemon),
) -> (Harness, mpsc::Sender<NotificationEnvelope>) {
    let (factory, daemon) = daemon;
    let (tx, rx) = mpsc::channel(8);
    let harness = Harness::with_queue(factory, daemon, 80, 24, EventQueue::from_receiver(rx));
    (harness, tx)
}

/// The panel body height: the title row through the hint row, inclusive.
fn panel_height(rows: &[String]) -> usize {
    let title = rows.iter().position(|row| row.starts_with("--- ")).unwrap();
    let hint = rows
        .iter()
        .position(|row| row.contains("scroll · ") || row.contains("move · "))
        .unwrap();
    hint - title + 1
}

/// The last command row of the generated command table.
fn last_command_row() -> String {
    rsia_tui::view::help::help_panel_lines(DEFAULT_BINDINGS)
        .pop()
        .expect("the help body has rows")
}

fn open_help(harness: &mut Harness) {
    harness.push_key(KeyCode::F(1), KeyModifiers::NONE);
}

// -- AC-1 ------------------------------------------------------------------

#[test]
fn ac1_a_panel_is_opaque() {
    let mut view = support::view();
    view.page
        .nodes
        .push(support::notice_node("SECRET-TRANSCRIPT"));
    // Prove the sentinel was on screen before the panel opened: the absence
    // assertion below is only meaningful if the transcript really carries it.
    let uncovered = support::frame_text(&view, 80, 24);
    assert!(
        uncovered.contains("SECRET-TRANSCRIPT"),
        "the transcript carries the sentinel before the panel opens: {uncovered}"
    );
    view.show_help();
    let text = support::frame_text(&view, 80, 24);
    let rows: Vec<&str> = text.lines().collect();
    let title = rows
        .iter()
        .position(|row| row.starts_with("--- help "))
        .unwrap();
    assert!(
        !rows[title..]
            .iter()
            .take(14)
            .any(|row| row.contains("SECRET-TRANSCRIPT")),
        "{text}"
    );
    // Every panel cell carries the overlay background token and the status
    // line below does not (spec 60.18 v1.9). 80x24: the capped help panel
    // spans rows 8..22 and the status line is row 22 (60.0 §7.3).
    let buffer = rsia_tui::render_buffer(&view, 80, 24);
    let overlay = rsia_tui::theme::theme();
    for row in u16::try_from(title).unwrap()..22 {
        let bg = buffer[(0, row)].bg;
        assert_eq!(
            bg, overlay.overlay_bg,
            "panel cell at row {row} is not the overlay background"
        );
    }
    assert_ne!(
        buffer[(0, 22)].bg,
        overlay.overlay_bg,
        "the status line keeps the default background"
    );
}

// -- AC-2 ------------------------------------------------------------------

#[test]
fn ac2_escape_closes_info_panels_and_keeps_the_draft() {
    let mut view = support::view();
    view.draft = "pending draft".to_string();
    view.draft_cursor = view.draft.chars().count();
    let cursor = view.draft_cursor;

    let openers: [fn(&mut TuiView); 3] = [
        |view| {
            assert!(view.show_help());
        },
        |view| {
            assert!(view.show_todos());
        },
        |view| {
            assert!(view.open_panel(PanelContent::info(
                PanelKind::Status,
                "status",
                vec!["turn idle".to_string()],
            )));
        },
    ];
    for open in openers {
        open(&mut view);
        assert!(view.panel.open);
        // The real Escape chord must resolve to the panel's close action in
        // this panel context, not just the direct view action.
        let chord = chord_for(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)).expect("Esc");
        assert_eq!(
            rsia_keymap::resolve(&chord, &context(&view, false)),
            Some(Action::PickerCancel),
            "Esc closes the open panel through the keymap"
        );
        assert_eq!(
            apply_view_action(&mut view, Action::PickerCancel),
            ViewEffect::Redraw
        );
        assert!(!view.panel.open, "Esc closes the panel");
        assert_eq!(view.draft, "pending draft");
        assert_eq!(view.draft_cursor, cursor);
    }
}

// -- AC-3 ------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn ac3_a_long_help_panel_scrolls_to_the_last_command() {
    let total = rsia_tui::view::help::help_panel_lines(DEFAULT_BINDINGS).len();
    let mut harness = Harness::new(fake_with_page(0), 80, 24);
    harness.prime_frame(80, 24);
    open_help(&mut harness);
    harness.run_until_quiet().await;
    harness
        .wait_until("the help panel", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.panel_open && frame.panel_kind == Some(PanelKind::Help))
        })
        .await;

    let hint_row = |frame: &str| -> String {
        frame
            .lines()
            .find(|row| row.contains("scroll · Esc close"))
            .expect("the hint row")
            .trim_end()
            .to_string()
    };
    let first = hint_row(&harness.last_frame());
    assert!(first.ends_with(&format!("1/{total}")), "{first}");

    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    let slid = hint_row(&harness.last_frame());
    assert!(slid.ends_with(&format!("2/{total}")), "{slid}");

    for _ in 0..total {
        harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    }
    harness.run_until_quiet().await;
    let last = last_command_row();
    assert!(
        harness.last_frame().contains(last.trim()),
        "the last command row must be reachable: {last}"
    );
    harness.close_input();
}

// -- AC-4 ------------------------------------------------------------------

#[test]
fn ac4_a_long_panel_is_at_most_sixty_percent() {
    let mut view = support::view();
    assert!(view.open_panel(PanelContent::info(
        PanelKind::Help,
        "help",
        (0..60).map(|index| format!("row {index}")).collect(),
    )));
    let small: Vec<String> = support::frame_text(&view, 80, 24)
        .lines()
        .map(str::to_string)
        .collect();
    let large: Vec<String> = support::frame_text(&view, 80, 40)
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(panel_height(&small), 14);
    assert_eq!(panel_height(&large), 24);
}

// -- AC-5 ------------------------------------------------------------------

fn assert_title_rule(view: &TuiView, title: &str) {
    let text = support::frame_text(view, 80, 24);
    let row = text
        .lines()
        .find(|row| row.starts_with(&format!("--- {title} ")))
        .unwrap_or_else(|| panic!("a title rule: {text}"));
    assert!(row.ends_with('-'), "the rule fills the width: {row}");
    assert_eq!(row.chars().count(), 80, "{row}");
}

#[test]
fn ac5_every_panel_title_is_a_full_width_rule() {
    let mut sessions = support::view();
    sessions.picker.open_page(
        Page {
            items: vec![support::summary("01JCE7Y8Z6QK4M2N8V3T5B9X1B")],
            next_cursor: Some(Cursor::new("next")),
            has_more: true,
        },
        0,
    );

    let mut help = support::view();
    assert!(help.show_help());
    // The spec §4 title carries the list version and counts, so the fixture
    // needs one pending item to produce `todos · v1 · 0/1`.
    let mut todos = support::view_with_todo();
    assert!(todos.show_todos());

    assert_title_rule(&sessions, "sessions");
    assert_title_rule(&help, "help");
    assert_title_rule(&todos, "todos · v1 · 0/1");
    // The other three titles are supplied by commands, not by this test. AC-7
    // opens each real command and asserts `--- status `, `--- config `, and
    // `--- help · help ` in the rendered frame; re-supplying those strings
    // here would only test this test's own argument.

    // Below four columns there is no room for a title: the rule is the prefix
    // alone, which is the documented exception.
    assert_eq!(title_rule("help", 4).to_string(), "--- ");
}

// -- AC-6 ------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn ac6_help_is_one_scroll_list_with_no_tab_section() {
    let lines = rsia_tui::view::help::help_panel_lines(DEFAULT_BINDINGS);
    let close = lines
        .iter()
        .position(|line| line.contains("F1/Esc close"))
        .expect("the close hint");
    let commands = lines
        .iter()
        .position(|line| line == "commands")
        .expect("the commands header");
    assert!(close < commands, "the notes come before the table");
    assert!(
        !lines
            .iter()
            .any(|line| line == "tab" || line.starts_with("tab ")),
        "no tab section"
    );

    let mut harness = Harness::new(fake_with_page(0), 80, 24);
    harness.prime_frame(80, 24);
    open_help(&mut harness);
    harness.run_until_quiet().await;
    harness
        .wait_until("the help panel", |frames, _| {
            frames.last().is_some_and(|frame| frame.panel_open)
        })
        .await;
    assert!(harness.last_frame().contains("F1/Esc close"));

    let total = lines.len();
    for _ in 0..total {
        harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    }
    harness.run_until_quiet().await;
    let last = last_command_row();
    assert!(
        harness.last_frame().contains(last.trim()),
        "Down reaches the last command: {last}"
    );
    harness.close_input();
}

// -- AC-7 ------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn ac7_info_panels_have_no_focus_row_and_add_no_card() {
    let (factory, daemon) = fake_with_page(0);
    let mut harness = Harness::with_daemon(factory, daemon, 80, 24);
    harness.prime_frame(80, 24);
    harness.run_until_quiet().await;
    let before_snapshot = harness.snapshot();
    let before = before_snapshot.last().expect("a frame");
    let (before_nodes, before_notes) = (before.page.nodes.len(), before.notes);

    let commands: [(&str, PanelKind, &str); 3] = [
        ("/status", PanelKind::Status, "--- status "),
        ("/config", PanelKind::Config, "--- config "),
        ("/help help", PanelKind::HelpCommand, "--- help · help "),
    ];
    for (command, kind, title) in commands {
        harness.type_text(command).await;
        harness.enter().await;
        harness
            .wait_until("the info panel", |frames, _| {
                frames.last().is_some_and(|frame| {
                    frame.panel_open && frame.panel_kind == Some(kind) && frame.text.contains(title)
                })
            })
            .await;
        let text = harness.last_frame();
        assert!(
            !text.lines().any(|row| row.starts_with("› ")),
            "{command} shows no focus row: {text}"
        );
        let after_snapshot = harness.snapshot();
        let after = after_snapshot.last().expect("a frame");
        assert_eq!(
            after.page.nodes.len(),
            before_nodes,
            "{command} adds no transcript node"
        );
        assert_eq!(
            after.notes, before_notes,
            "{command} appends no card: notes went from {before_notes} to {}",
            after.notes
        );
        harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
        harness.run_until_quiet().await;
        assert!(!harness.snapshot().last().expect("a frame").panel_open);
    }
    harness.close_input();
}

// -- AC-8 ------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn ac8_resume_keeps_the_marker_switches_and_loads_more() {
    let (factory, daemon) = fake_with_page(0);
    let current = rsia_protocol::SessionSummary {
        turn_count: 2,
        ..daemon.current_summary()
    };
    let alternate_id =
        rsia_protocol::SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1C").expect("a fixture id");
    let alternate = support::summary("01JCE7Y8Z6QK4M2N8V3T5B9X1C");
    let daemon = daemon
        .with_sessions(vec![current, alternate])
        .with_session_page(1);
    let mut harness = Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/resume").await;
    harness.enter().await;
    harness
        .wait_until("the first picker page", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.picker_open
                    && frame.text.contains("[current]")
                    && frame.text.contains("2 turns")
                    && !frame.text.contains("3 turns")
            })
        })
        .await;
    let text = harness.last_frame();
    let focused: Vec<&str> = text.lines().filter(|row| row.starts_with("› ")).collect();
    assert_eq!(focused.len(), 1, "one focus marker: {text}");
    assert!(focused[0].contains("[current]"), "{}", focused[0]);
    assert!(text.contains("load more"), "{text}");

    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness
        .wait_until("the appended second page", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("3 turns"))
        })
        .await;
    assert_eq!(harness.daemon.session_list_requests(), 2);
    assert_eq!(
        harness
            .daemon
            .last_session_list_params()
            .expect("the page request")["cursor"],
        "1"
    );

    // The first Down asked for the next page without moving off the last item;
    // the appended row is one more Down away.
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.enter().await;
    harness
        .wait_until("the switched session", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.session_id == alternate_id)
        })
        .await;
    assert_eq!(harness.daemon.attach_requests(), 2);
    harness.close_input();
}

// -- AC-9 ------------------------------------------------------------------

#[test]
fn ac9_only_one_focus_marker_remains() {
    let mut view = support::view();
    view.picker.open_page(
        Page {
            items: vec![support::summary("01JCE7Y8Z6QK4M2N8V3T5B9X1B")],
            next_cursor: None,
            has_more: false,
        },
        0,
    );
    let text = support::frame_text(&view, 80, 24);
    assert_eq!(text.matches('›').count(), 1, "{text}");
    let row = text
        .lines()
        .find(|row| row.contains("01JCE7Y8"))
        .expect("a picker row");
    assert!(row.starts_with("› "), "{row}");
    assert!(!text.contains("› /"), "{text}");

    // The completion overlay is the other picker-shaped surface: its selected
    // row carries the same single `› ` marker.
    let mut completion = support::view();
    completion.draft = "/".to_string();
    completion.draft_cursor = 1;
    let completion_text = support::frame_text(&completion, 80, 24);
    assert_eq!(completion_text.matches('›').count(), 1, "{completion_text}");
    let selected = completion_text
        .lines()
        .find(|row| row.starts_with("› "))
        .expect("a selected completion row");
    assert!(selected.starts_with("› /help"), "{selected}");
}

// -- AC-10 -----------------------------------------------------------------

#[test]
fn ac10_the_key_contract_is_frozen_and_left_is_swallowed() {
    assert!(rsia_keymap::validate(DEFAULT_BINDINGS).is_empty());
    let lines = rsia_tui::view::help::help_panel_lines(DEFAULT_BINDINGS);
    assert!(
        lines.iter().any(|line| line.contains("[picker]")),
        "the help body keeps the picker scope label"
    );

    let mut view = support::view();
    view.draft = "keep".to_string();
    view.draft_cursor = 4;
    assert!(view.open_panel(PanelContent::info(
        PanelKind::Status,
        "status",
        vec!["turn idle".to_string()],
    )));
    let chord = chord_for(KeyEvent::new(KeyCode::Left, KeyModifiers::NONE)).expect("a chord");
    assert_eq!(
        rsia_keymap::resolve(&chord, &context(&view, false)),
        Some(Action::Swallow)
    );
    assert_eq!(
        apply_view_action(&mut view, Action::Swallow),
        ViewEffect::Unchanged
    );
    assert!(view.panel.open);
    assert_eq!(view.draft, "keep");
    assert_eq!(view.draft_cursor, 4);
}

// -- AC-11 -----------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn ac11_an_approval_closes_an_open_panel() {
    let (mut harness, events) = injectable(fake_with_page(0));
    let session = harness.daemon.session_id();
    harness.prime_frame(80, 24);
    open_help(&mut harness);
    harness.run_until_quiet().await;
    assert!(harness.snapshot().last().expect("a frame").panel_open);

    events
        .send(support::approval_requested(
            session,
            &ApprovalId::new().to_string(),
        ))
        .await
        .expect("the queue is open");
    harness
        .wait_until("the approval", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.facts.pending_interaction.is_some())
        })
        .await;
    assert!(!harness.snapshot().last().expect("a frame").panel_open);
    harness.close_input();
}

#[test]
fn ac11_completion_still_opens_when_no_panel_is_open() {
    let mut view = support::view();
    view.draft = "/".to_string();
    view.draft_cursor = 1;
    assert!(!view.panel.open);
    let text = support::frame_text(&view, 80, 24);
    assert!(text.contains("› /help"), "{text}");
}

// -- AC-12 -----------------------------------------------------------------

#[test]
fn ac12_a_panel_hugs_the_status_line_and_grows_upward() {
    // 80x24: top bar 1 + transcript 17 + composer status 1 + editor 3 +
    // status 1 + hints 1, so the status line is row 22 and the hint row of
    // any open panel sits at row 21.
    let mut long = support::view();
    assert!(long.open_panel(PanelContent::info(
        PanelKind::Help,
        "help",
        (0..60).map(|index| format!("row {index}")).collect(),
    )));
    let rows: Vec<String> = support::frame_text(&long, 80, 24)
        .lines()
        .map(str::to_string)
        .collect();
    let hint = rows
        .iter()
        .position(|row| row.contains("scroll · "))
        .unwrap();
    assert_eq!(hint, 21, "the hint row sits just above the status line");
    let title = rows.iter().position(|row| row.starts_with("--- ")).unwrap();
    assert_eq!(title, 8, "the 14-row capped panel grows upward from row 21");

    // A short panel hugs the same bottom edge, so the transcript above it
    // stays visible instead of the panel hanging from the top of the area.
    let mut short = support::view();
    assert!(short.open_panel(PanelContent::info(
        PanelKind::Status,
        "status",
        vec!["model: a".to_string(), "session: b".to_string()],
    )));
    let rows: Vec<String> = support::frame_text(&short, 80, 24)
        .lines()
        .map(str::to_string)
        .collect();
    let hint = rows
        .iter()
        .position(|row| row.contains("scroll · "))
        .unwrap();
    assert_eq!(hint, 21, "the short panel hugs the same bottom edge");
    let title = rows
        .iter()
        .position(|row| row.starts_with("--- status "))
        .unwrap();
    assert_eq!(title, 18, "the 4-row panel starts at row 18");
}

// -- Narrow frames ---------------------------------------------------------

#[test]
fn a_narrow_panel_truncates_its_title_without_wrapping() {
    // `frame_text` pads every row to the buffer width, so a row-length check
    // can never fail. Compare the rendered title row with the shared
    // `title_rule` output instead, and prove the panel really opened.
    let title = "status · a title far wider than the narrow frame";
    let mut view = support::view();
    assert!(view.open_panel(PanelContent::info(
        PanelKind::Status,
        title,
        (0..20).map(|index| format!("row {index}")).collect(),
    )));
    for width in [20, 30] {
        let text = support::frame_text(&view, width, 24);
        let rows: Vec<&str> = text.lines().collect();
        let title_at = rows
            .iter()
            .position(|row| row.starts_with("--- "))
            .expect("a title rule");
        assert_eq!(
            rows[title_at],
            title_rule(title, width).to_string(),
            "the rendered title is the truncated rule at width {width}: {text}"
        );
        assert!(
            !text.contains("far wider"),
            "the title suffix is truncated, not wrapped: {text}"
        );
        let hint_at = rows
            .iter()
            .position(|row| row.contains("up/down scroll"))
            .unwrap_or_else(|| panic!("a hint row: {text}"));
        assert_eq!(
            hint_at,
            title_at + 13,
            "a wrapped title would push the hint down at width {width}: {text}"
        );
    }
}

// -- Held keys -------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_held_escape_closes_one_panel_and_does_not_cancel_the_turn() {
    let mut harness = Harness::active_turn(80, 24);
    harness.run_until_quiet().await;
    assert!(harness.is_running());
    harness.type_text("/status").await;
    harness.enter().await;
    harness
        .wait_until("the status panel", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.panel_open && frame.panel_kind == Some(PanelKind::Status)
            })
        })
        .await;

    // Two presses with no release: the second belongs to the activation
    // guard and must not reach the Escape ladder's cancel-turn step.
    harness.push_key(KeyCode::Esc, KeyModifiers::NONE);
    harness.push_key(KeyCode::Esc, KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert!(
        !harness.snapshot().last().expect("a frame").panel_open,
        "the first Esc closes the panel"
    );
    assert_eq!(
        harness.daemon.cancel_requests(),
        0,
        "the swallowed second Esc never cancels the turn"
    );
    harness.close_input();
}
