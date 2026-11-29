//! `/skill` and the fixed read preamble.
//!
//! The command layer only decides what to do; the interactive loop applies the
//! effect. These tests drive `execute` directly with a model whose skill list
//! is already known, and drive the loop for the draft/history lifecycle.

mod support;

use std::time::Duration;

use crossterm::event::{KeyCode, KeyModifiers};
use rsia_protocol::{ErrorCode, SessionId};
use rsia_tui::command::{
    CommandEffect, CommandError, CommandModel, OwnedCommand, execute, skill_prompt,
};
use rsia_tui::{
    SessionCommandSender, SessionFactory, SessionNotice, TuiState, TuiView, spawn_session,
};

fn model(view: &TuiState) -> CommandModel<'_> {
    CommandModel {
        state: view,
        replay_active: false,
        client_id: rsia_protocol::ClientId::new(),
        width: 60,
    }
}

fn command(name: &str, args: &[&str], rest: &str, raw: &str) -> OwnedCommand {
    OwnedCommand {
        name: name.to_string(),
        args: args.iter().map(|arg| (*arg).to_string()).collect(),
        raw: raw.to_string(),
        rest: rest.to_string(),
    }
}

/// A sender backed by the fake daemon so query commands have a live actor.
async fn sender_from(factory: &SessionFactory) -> SessionCommandSender {
    let (mut client, _events) = factory.resume(SessionId::new(), 0);
    client.connect().await.expect("connect");
    let (sender, mut notices) = spawn_session(SessionId::new(), client, Duration::from_secs(1));
    tokio::spawn(async move { while notices.recv().await.is_some() {} });
    sender
}

fn view_with_skills(names: &[&str]) -> TuiView {
    let mut view = support::view();
    view.skills = names.iter().map(|name| (*name).to_string()).collect();
    view.skills_available = true;
    view
}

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
async fn skill_without_a_daemon_is_unavailable() {
    // The list never arrived, so `/skill` refuses instead of guessing.
    let (factory, _daemon) = support::fake_daemon::fake_with_page(0);
    let sender = sender_from(&factory).await;
    let view = support::view();
    let result = execute(
        command("skill", &["foo"], " foo", "/skill foo"),
        &model(&view),
        &sender,
    )
    .await;
    assert_eq!(
        result,
        Err(CommandError::Unavailable(
            "skill list unavailable; the daemon has no skills API".to_string()
        ))
    );
}

#[tokio::test]
async fn skill_without_an_instruction_sets_the_draft() {
    let (factory, _daemon) = support::fake_daemon::fake_with_page(0);
    let sender = sender_from(&factory).await;
    let view = view_with_skills(&["foo"]);
    let effect = execute(
        command("skill", &["foo"], " foo", "/skill foo"),
        &model(&view),
        &sender,
    )
    .await
    .expect("a known skill");
    assert_eq!(
        effect,
        CommandEffect::SetDraft {
            text: "/skill foo ".to_string(),
            note: Some("enter an instruction".to_string()),
        }
    );
}

#[tokio::test]
async fn skill_with_an_instruction_submits_the_preamble_and_recalls_the_command() {
    let (factory, _daemon) = support::fake_daemon::fake_with_page(0);
    let sender = sender_from(&factory).await;
    let view = view_with_skills(&["foo"]);
    let effect = execute(
        command(
            "skill",
            &["foo", "run", "a", "--", "b"],
            " foo run  a -- b",
            "/skill foo run  a -- b",
        ),
        &model(&view),
        &sender,
    )
    .await
    .expect("a known skill");
    let CommandEffect::SubmitPrompt { prompt, recall } = effect else {
        panic!("expected a submitted prompt, got {effect:?}");
    };
    assert!(prompt.starts_with("Use the skill \"foo\". Before acting, read it with"));
    assert!(prompt.ends_with("run  a -- b"));
    assert_eq!(recall, "/skill foo run  a -- b");
}

#[tokio::test]
async fn an_uppercase_skill_sets_a_canonical_lowercase_draft() {
    let (factory, _daemon) = support::fake_daemon::fake_with_page(0);
    let sender = sender_from(&factory).await;
    let view = view_with_skills(&["foo"]);
    let effect = execute(
        command("skill", &["FOO"], " FOO", "/skill FOO"),
        &model(&view),
        &sender,
    )
    .await
    .expect("the name is matched case-insensitively");
    assert_eq!(
        effect,
        CommandEffect::SetDraft {
            text: "/skill foo ".to_string(),
            note: Some("enter an instruction".to_string()),
        }
    );
}

#[tokio::test]
async fn an_uppercase_skill_with_an_instruction_submits_the_canonical_name() {
    let (factory, _daemon) = support::fake_daemon::fake_with_page(0);
    let sender = sender_from(&factory).await;
    let view = view_with_skills(&["foo"]);
    let effect = execute(
        command(
            "skill",
            &["FOO", "run", "tests"],
            " FOO run tests",
            "/skill FOO run tests",
        ),
        &model(&view),
        &sender,
    )
    .await
    .expect("the name is matched case-insensitively");
    let CommandEffect::SubmitPrompt { prompt, .. } = effect else {
        panic!("expected a submitted prompt, got {effect:?}");
    };
    assert!(prompt.contains("name=\"foo\""), "{prompt}");
    assert!(prompt.ends_with("run tests"), "{prompt}");
}

#[tokio::test]
async fn an_unknown_skill_is_refused_with_suggestions() {
    let (factory, _daemon) = support::fake_daemon::fake_with_page(0);
    let sender = sender_from(&factory).await;
    let view = view_with_skills(&["foo", "foobar"]);
    let result = execute(
        command("skill", &["fo"], " fo", "/skill fo"),
        &model(&view),
        &sender,
    )
    .await;
    let Err(CommandError::Unavailable(note)) = result else {
        panic!("expected an unavailable note, got {result:?}");
    };
    assert_eq!(
        note, "unknown skill: fo (did you mean: foo, foobar)",
        "the parenthetical has no space before its close"
    );
    assert!(note.contains("unknown skill: fo"), "{note}");
    assert!(note.contains("foo"), "{note}");
    assert!(note.contains("foobar"), "{note}");
}

#[tokio::test]
async fn an_unknown_skill_without_suggestions_omits_the_parenthetical() {
    let (factory, _daemon) = support::fake_daemon::fake_with_page(0);
    let sender = sender_from(&factory).await;
    let view = view_with_skills(&["foo"]);
    let result = execute(
        command("skill", &["zzz"], " zzz", "/skill zzz"),
        &model(&view),
        &sender,
    )
    .await;
    assert_eq!(
        result,
        Err(CommandError::Unavailable("unknown skill: zzz".to_string()))
    );
}

#[tokio::test]
async fn a_filtered_double_dash_is_not_treated_as_the_skill_name() {
    let (factory, _daemon) = support::fake_daemon::fake_with_page(0);
    let sender = sender_from(&factory).await;
    let view = view_with_skills(&["foo"]);
    // The parser drops a bare `--` from `args`, but the name comes from the
    // raw first token, so `--` must not silently promote `foo` to the name.
    let result = execute(
        command("skill", &["foo"], " -- foo", "/skill -- foo"),
        &model(&view),
        &sender,
    )
    .await;
    assert_eq!(
        result,
        Err(CommandError::Unavailable("unknown skill: --".to_string()))
    );
}

#[tokio::test(start_paused = true)]
async fn the_loop_submits_a_skill_clears_and_recalls_the_command() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;

    harness.type_text("/skill foo run tests").await;
    harness.enter().await;
    harness
        .wait_until("the skill turn", |_, daemon| {
            !daemon.turn_requests().is_empty()
        })
        .await;

    let text = &harness.daemon.turn_requests()[0].text;
    assert!(
        text.starts_with("Use the skill \"foo\". Before acting, read it with"),
        "{text}"
    );
    assert!(
        text.contains("skill_manage(action=\"read\", name=\"foo\")"),
        "{text}"
    );
    assert!(text.ends_with("run tests"), "{text}");

    // A receipt clears the command line, which is what history then recalls.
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
                .is_some_and(|frame| frame.draft == "/skill foo run tests")
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_failed_skill_submit_keeps_the_command_line() {
    let (factory, daemon) = support::fake_daemon::fake_failing_turn();
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;

    harness.type_text("/skill foo run tests").await;
    harness.enter().await;
    harness
        .wait_until("the submit failure", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("submit failed"))
        })
        .await;
    let last = harness.last_frame();
    let draft = harness
        .snapshot()
        .last()
        .map(|frame| frame.draft.clone())
        .unwrap_or_default();
    assert_eq!(
        draft, "/skill foo run tests",
        "a failed submit keeps the command line"
    );
    assert!(!last.is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_unsupported_skills_list_refuses_a_later_skill() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_skills_error(ErrorCode::NotImplemented);
    // The attach-time `skills.list` fails, so `/skill` has no names to match.
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;

    harness.type_text("/skill foo run tests").await;
    harness.enter().await;
    harness
        .wait_until("the refused skill", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("skill list unavailable"))
        })
        .await;
    assert!(harness.daemon.turn_requests().is_empty());
    harness.close_input();
}

#[tokio::test]
async fn a_reconnect_requeries_the_skill_names() {
    // Spec 60.18 v1.8: the names load at attach and again on every reconnect,
    // so a transient attach-time failure does not refuse `/skill` forever.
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
