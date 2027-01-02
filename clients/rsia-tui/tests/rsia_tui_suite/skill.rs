#![allow(dead_code, unused_imports)]
//! Skill slash commands and the fixed read preamble.
//!
//! A visible skill is submitted as an ordinary prompt whose text is
//! [`skill_prompt`]; these tests drive the interactive loop for the
//! draft/history lifecycle.

use crate::support;

use std::time::Duration;

use crossterm::event::{KeyCode, KeyModifiers};
use rsia_protocol::{ErrorCode, SessionId};
use rsia_tui::command::skill_prompt;
use rsia_tui::{SessionNotice, spawn_session};

#[test]
fn the_prompt_is_the_exact_fixed_message() {
    assert_eq!(
        skill_prompt("foo", "do it"),
        "Use the skill \"foo\". Before acting, read it with\n\
         skill_manage(action=\"read\", name=\"foo\").\n\n\
         do it"
    );
}

#[test]
fn the_prompt_carries_the_fixed_read_preamble_and_raw_instruction() {
    let prompt = skill_prompt("foo", "run cargo test -- --nocapture");
    assert!(prompt.starts_with("Use the skill \"foo\". Before acting, read it with"));
    assert!(prompt.contains("skill_manage(action=\"read\", name=\"foo\")"));
    assert!(prompt.ends_with("run cargo test -- --nocapture"));
}

#[tokio::test]
async fn a_reconnect_requeries_the_skill_names() {
    // Spec 60.18 v1.8: the names load at attach and again on every reconnect,
    // so a transient attach-time failure does not refuse a skill invocation forever.
    let (factory, _daemon) = support::fake_daemon::fake_with_page(0);
    let (mut client, _events) = factory.resume(SessionId::new(), 0);
    client.connect().await.expect("connect");
    let (sender, mut notices) = spawn_session(SessionId::new(), client, Duration::from_secs(1));

    sender.load_skills();
    let attached = notices.recv().await.expect("the attach-time list");
    assert!(matches!(attached, SessionNotice::SkillsListed(Some(_))));

    sender.reconnect();
    let reconnected = notices.recv().await.expect("the reconnect notice");
    assert!(matches!(reconnected, SessionNotice::Reconnected(_)));
    let requeried = notices.recv().await.expect("the re-queried list");
    assert!(matches!(requeried, SessionNotice::SkillsListed(Some(_))));
}

#[tokio::test(start_paused = true)]
async fn ac5_a_skill_slash_command_submits_the_expanded_prompt() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;

    harness.type_text("/foo run tests").await;
    harness.enter().await;
    harness
        .wait_until("the skill turn", |_, daemon| {
            !daemon.turn_requests().is_empty()
        })
        .await;

    assert_eq!(
        harness.daemon.turn_requests()[0].text,
        skill_prompt("foo", "run tests")
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac6_a_skill_without_an_instruction_becomes_a_draft() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;

    harness.type_text("/foo").await;
    harness.enter().await;
    harness
        .wait_until("the draft", |frames, _| {
            frames.last().is_some_and(|frame| frame.draft == "/foo ")
        })
        .await;

    assert!(harness.last_frame().contains("enter an instruction"));
    assert!(harness.daemon.turn_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_whitespace_only_instruction_becomes_a_draft() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;

    harness.type_text("/foo   ").await;
    harness.enter().await;
    harness
        .wait_until("the draft", |frames, _| {
            frames.last().is_some_and(|frame| frame.draft == "/foo ")
        })
        .await;
    assert!(harness.daemon.turn_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_uppercase_skill_draft_uses_the_canonical_name() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;

    harness.type_text("/FOO").await;
    harness.enter().await;
    harness
        .wait_until("the canonical draft", |frames, _| {
            frames.last().is_some_and(|frame| frame.draft == "/foo ")
        })
        .await;
    assert!(harness.daemon.turn_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_skill_submit_clears_and_recalls_the_command_line() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;

    harness.type_text("/foo run tests").await;
    harness.enter().await;
    harness
        .wait_until("the skill turn", |_, daemon| {
            !daemon.turn_requests().is_empty()
        })
        .await;
    harness
        .wait_until("the cleared editor", |frames, _| {
            frames.last().is_some_and(|frame| frame.draft.is_empty())
        })
        .await;
    harness.press(KeyCode::Up, KeyModifiers::NONE).await;
    harness
        .wait_until("the recalled command", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.draft == "/foo run tests")
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn repeated_spaces_survive_in_the_instruction() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;

    harness.type_text("/foo run  a  b").await;
    harness.enter().await;
    harness
        .wait_until("the skill turn", |_, daemon| {
            !daemon.turn_requests().is_empty()
        })
        .await;
    assert_eq!(
        harness.daemon.turn_requests()[0].text,
        skill_prompt("foo", "run  a  b")
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_uppercase_skill_name_submits_the_canonical_spelling() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;

    harness.type_text("/FOO run tests").await;
    harness.enter().await;
    harness
        .wait_until("the skill turn", |_, daemon| {
            !daemon.turn_requests().is_empty()
        })
        .await;

    assert_eq!(
        harness.daemon.turn_requests()[0].text,
        skill_prompt("foo", "run tests")
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_skill_named_like_a_static_command_never_shadows_it() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_skills(&["help", "foo"]);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;

    harness.type_text("/help").await;
    harness.enter().await;
    harness
        .wait_until("the help panel", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("F1/Esc close"))
        })
        .await;
    assert!(harness.daemon.turn_requests().is_empty());

    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness.type_text("/Help").await;
    harness.enter().await;
    harness
        .wait_until("the turn", |_, daemon| !daemon.turn_requests().is_empty())
        .await;
    assert_eq!(harness.daemon.turn_requests()[0].text, "/Help");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_unavailable_skill_list_leaves_the_text_alone() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_skills_error(ErrorCode::NotImplemented);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;

    harness.type_text("/foo run tests").await;
    harness.enter().await;
    harness
        .wait_until("the turn", |_, daemon| !daemon.turn_requests().is_empty())
        .await;
    assert_eq!(harness.daemon.turn_requests()[0].text, "/foo run tests");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac9_unmatched_slash_tokens_stay_text() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;

    for input in ["/usr/bin", "/nope"] {
        harness.type_text(input).await;
        harness.enter().await;
        harness
            .wait_until("the turn", |_, daemon| {
                daemon
                    .turn_requests()
                    .last()
                    .is_some_and(|request| request.text == input)
            })
            .await;
        assert_eq!(harness.daemon.turn_requests().last().unwrap().text, input);
        harness
            .wait_until("the cleared editor", |frames, _| {
                frames.last().is_some_and(|frame| frame.draft.is_empty())
            })
            .await;
    }

    // A bare `/` opens the overlay; Esc dismisses it, so Enter sends the slash
    // itself as ordinary text.
    harness.type_text("/").await;
    harness
        .wait_until("the command overlay", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("› /help"))
        })
        .await;
    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness.enter().await;
    harness
        .wait_until("the slash turn", |_, daemon| {
            daemon
                .turn_requests()
                .last()
                .is_some_and(|request| request.text == "/")
        })
        .await;
    assert_eq!(harness.daemon.turn_requests().last().unwrap().text, "/");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac10_the_removed_skill_command_is_plain_text() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;

    harness.type_text("/skill foo bar").await;
    harness.enter().await;
    harness
        .wait_until("the turn", |_, daemon| !daemon.turn_requests().is_empty())
        .await;
    assert_eq!(harness.daemon.turn_requests()[0].text, "/skill foo bar");
    harness.close_input();
}
