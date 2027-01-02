#![allow(dead_code, unused_imports)]
//! The submit decision is pure: it decides from the live resume status and the
//! draft whether a submission may be sent, without touching the actor.
//!
//! It also covers the local `/copy` extraction: which message block the
//! command reads and how it reports a message it cannot copy.

use crate::support;

use std::time::Duration;

use rsia_client::ResumeStatus;
use rsia_protocol::Timestamp;
use rsia_tui::{
    CopyFormat, SubmitDecision, TuiState,
    command::{
        CommandEffect, CommandError, CommandModel, OwnedCommand, copy_code_text, copy_message_text,
        execute_copy, execute_theme,
    },
    submit_decision,
};
use rsia_ui_model::{UiBlock, UiNode, UiNodeId, UiNodeKind};

/// One assistant message node carrying `blocks`; `streaming` marks it live.
fn assistant(blocks: &[UiBlock], streaming: bool) -> UiNode {
    UiNode {
        id: UiNodeId("assistant".to_string()),
        seq: 0,
        turn_id: None,
        created_at: Timestamp::from_millis(0),
        revision: 1,
        kind: UiNodeKind::AssistantMessage {
            blocks: blocks.to_vec(),
            streaming,
            error: None,
        },
    }
}

fn view_with_nodes(nodes: Vec<UiNode>) -> TuiState {
    let mut view = support::view();
    view.page.nodes = nodes;
    view
}

fn view_with_assistant_blocks(blocks: &[UiBlock]) -> TuiState {
    view_with_nodes(vec![assistant(blocks, false)])
}

fn model(view: &TuiState) -> CommandModel<'_> {
    CommandModel {
        state: view,
        replay_active: false,
        client_id: rsia_protocol::ClientId::new(),
        width: 60,
    }
}

/// One parsed command with `args`; `raw` and `rest` are left empty.
fn command(name: &str, args: &[&str]) -> OwnedCommand {
    OwnedCommand {
        name: name.to_string(),
        args: args.iter().map(|arg| (*arg).to_string()).collect(),
        raw: String::new(),
        rest: String::new(),
    }
}

fn copy(view: &TuiState, args: &[&str]) -> Result<CommandEffect, CommandError> {
    let args = args
        .iter()
        .map(|arg| (*arg).to_string())
        .collect::<Vec<_>>();
    execute_copy(&args, &model(view))
}

#[test]
fn submitting_while_reconnecting_is_not_ready() {
    let status = ResumeStatus::Reconnecting {
        attempt: 1,
        next_delay: Duration::from_secs(1),
    };
    assert_eq!(submit_decision(&status, "hello"), SubmitDecision::NotReady);
    assert_eq!(submit_decision(&status, "  "), SubmitDecision::Empty);
    assert_eq!(
        submit_decision(&ResumeStatus::Attached, "hello"),
        SubmitDecision::Send("hello".into())
    );
}

#[test]
fn copy_message_joins_text_blocks_in_order() {
    let view = view_with_assistant_blocks(&[
        UiBlock::Text("first".into()),
        UiBlock::Reasoning("hidden".into()),
        UiBlock::Text("second".into()),
    ]);
    assert_eq!(copy_message_text(&view).as_deref(), Some("first\n\nsecond"));
}

#[test]
fn copy_reads_the_last_assistant_message() {
    let view = view_with_nodes(vec![
        assistant(&[UiBlock::Text("older".into())], false),
        assistant(&[UiBlock::Text("newer".into())], false),
    ]);
    assert_eq!(copy_message_text(&view).as_deref(), Some("newer"));
}

#[test]
fn copy_skips_a_reasoning_only_message_and_uses_the_older_text() {
    let view = view_with_nodes(vec![
        assistant(&[UiBlock::Text("older".into())], false),
        assistant(&[UiBlock::Reasoning("thinking".into())], false),
    ]);
    assert_eq!(copy_message_text(&view).as_deref(), Some("older"));
    assert_eq!(
        copy(&view, &[]),
        Ok(CommandEffect::Copy {
            text: "older".into(),
            format: CopyFormat::Markdown,
        })
    );
}

#[test]
fn copy_message_strips_terminal_controls() {
    let view = view_with_assistant_blocks(&[UiBlock::Text("\u{1b}]52;c;x\u{7}ok".into())]);
    let text = copy_message_text(&view).expect("a message");
    assert!(!text.contains('\u{1b}'), "ESC must not reach the clipboard");
    assert!(!text.contains('\u{7}'), "BEL must not reach the clipboard");
    assert!(text.contains("ok"), "visible text survives");
}

#[test]
fn copy_code_reads_the_last_code_target() {
    let view = view_with_assistant_blocks(&[UiBlock::Text("```sh\ncargo test\n```".into())]);
    assert_eq!(copy_code_text(&view, 60).as_deref(), Some("cargo test"));
}

#[test]
fn copy_code_reads_the_last_of_several_code_blocks() {
    let view = view_with_assistant_blocks(&[UiBlock::Text(
        "```sh\nfirst\n```\nbetween\n```rust\nsecond\n```".into(),
    )]);
    assert_eq!(copy_code_text(&view, 60).as_deref(), Some("second"));
}

#[test]
fn copy_defaults_to_markdown_and_code_to_plain_text() {
    let view =
        view_with_assistant_blocks(&[UiBlock::Text("hello\n\n```sh\ncargo test\n```".into())]);
    assert_eq!(
        copy(&view, &[]),
        Ok(CommandEffect::Copy {
            text: "hello\n\n```sh\ncargo test\n```".into(),
            format: CopyFormat::Markdown,
        })
    );
    assert_eq!(
        copy(&view, &["message"]),
        Ok(CommandEffect::Copy {
            text: "hello\n\n```sh\ncargo test\n```".into(),
            format: CopyFormat::Markdown,
        })
    );
    assert_eq!(
        copy(&view, &["code"]),
        Ok(CommandEffect::Copy {
            text: "cargo test".into(),
            format: CopyFormat::PlainText,
        })
    );
}

#[test]
fn copy_rejects_an_unknown_value() {
    let view = view_with_assistant_blocks(&[UiBlock::Text("hello".into())]);
    assert_eq!(
        copy(&view, &["foo"]),
        Err(CommandError::BadArguments("copy [message|code]".into()))
    );
}

#[test]
fn copy_refuses_a_streaming_message() {
    let view = view_with_nodes(vec![assistant(&[UiBlock::Text("hello".into())], true)]);
    assert_eq!(
        copy(&view, &[]),
        Err(CommandError::Unavailable(
            "Message is still streaming".into()
        ))
    );
    assert_eq!(
        copy(&view, &["code"]),
        Err(CommandError::Unavailable(
            "Message is still streaming".into()
        ))
    );
}

#[test]
fn copy_without_an_assistant_message_reports_it() {
    let view = view_with_nodes(vec![]);
    assert_eq!(
        copy(&view, &[]),
        Err(CommandError::Unavailable(
            "No assistant message found".into()
        ))
    );
}

#[test]
fn copy_code_without_a_code_block_reports_it() {
    let view = view_with_assistant_blocks(&[UiBlock::Text("no fence here".into())]);
    assert_eq!(
        copy(&view, &["code"]),
        Err(CommandError::Unavailable("No code block found".into()))
    );
}

#[test]
fn theme_without_an_argument_reports_choice_and_resolution() {
    let _guard = rsia_tui::theme::install_for_test(
        rsia_tui::theme::Theme::light(),
        Some(rsia_tui::theme::ThemeMode::Light),
        rsia_tui::theme::ThemeSource::Session,
    );
    assert_eq!(
        execute_theme(&command("theme", &[])).unwrap(),
        CommandEffect::Notice("theme: light (resolved: light) · set with [tui] theme".to_owned())
    );
}

#[test]
fn theme_auto_reports_auto_and_the_resolved_mode() {
    let _guard = rsia_tui::theme::install_for_test_detected(
        rsia_tui::theme::Theme::light(),
        None,
        Some(rsia_tui::theme::ThemeMode::Light),
        rsia_tui::theme::ThemeSource::Detected,
    );
    let effect = execute_theme(&command("theme", &[])).unwrap();
    assert_eq!(
        effect,
        CommandEffect::Notice("theme: auto (resolved: light) · set with [tui] theme".to_owned())
    );
}

#[test]
fn theme_accepts_case_insensitive_choices() {
    for (raw, explicit) in [
        ("DARK", Some(rsia_tui::theme::ThemeMode::Dark)),
        ("light", Some(rsia_tui::theme::ThemeMode::Light)),
        ("auto", None),
    ] {
        assert_eq!(
            execute_theme(&command("theme", &[raw])).unwrap(),
            CommandEffect::ThemeSwitch { explicit }
        );
    }
}

#[test]
fn an_invalid_theme_is_a_usage_error() {
    assert_eq!(
        execute_theme(&command("theme", &["blue"])),
        Err(CommandError::BadArguments(
            "/theme [auto|dark|light]".to_owned()
        ))
    );
}

#[test]
fn no_color_reports_plain_and_cannot_be_restored() {
    let _guard = rsia_tui::theme::install_for_test(
        rsia_tui::theme::Theme::plain(),
        None,
        rsia_tui::theme::ThemeSource::Fallback,
    );
    assert_eq!(
        execute_theme(&command("theme", &[])).unwrap(),
        CommandEffect::Notice("theme: plain (NO_COLOR) · set with [tui] theme".to_owned())
    );
    let resolved = rsia_tui::theme::apply(
        Some(rsia_tui::theme::ThemeMode::Dark),
        rsia_tui::theme::ThemeSource::Session,
    );
    assert_eq!(resolved.color_mode, rsia_tui::theme::ColorMode::NoColor);
    assert_eq!(
        rsia_tui::theme::theme().mode,
        rsia_tui::theme::ThemeMode::Light
    );
}

fn attach_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("rsia-attach-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test(start_paused = true)]
async fn attach_stages_a_file_and_the_next_turn_carries_it() {
    let dir = attach_dir("staged");
    let path = dir.join("notes.txt");
    std::fs::write(&path, "attachment body").unwrap();

    let (factory, daemon) = support::fake_daemon::fake_with_blob_put(false);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness
        .type_text(&format!("/attach {}", path.display()))
        .await;
    harness.enter().await;
    harness
        .wait_until("the attachment note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("Attached notes.txt"))
        })
        .await;

    harness.type_text("hello").await;
    harness.enter().await;
    harness
        .wait_until("the turn", |_, daemon| !daemon.turn_params().is_empty())
        .await;
    let params = &harness.daemon.turn_params()[0];
    assert_eq!(params["attachments"].as_array().map(Vec::len), Some(1));
    let content = params["message"]["content"].as_array().expect("content");
    assert_eq!(content[0]["type"], "text");
    assert_eq!(content[1]["type"], "file");
    assert_eq!(content[1]["name"], "notes.txt");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_failed_upload_keeps_the_draft_and_reports_it() {
    let dir = attach_dir("failed");
    let path = dir.join("notes.txt");
    std::fs::write(&path, "attachment body").unwrap();

    let (factory, daemon) = support::fake_daemon::fake_with_blob_put(true);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness
        .type_text(&format!("/attach {}", path.display()))
        .await;
    harness.enter().await;
    harness
        .wait_until("the failure note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("attach failed"))
        })
        .await;
    assert!(harness.daemon.turn_params().is_empty());

    harness.type_text("hello").await;
    assert_eq!(
        harness.snapshot().last().map(|frame| frame.draft.clone()),
        Some("hello".to_string())
    );
    harness.close_input();
}
