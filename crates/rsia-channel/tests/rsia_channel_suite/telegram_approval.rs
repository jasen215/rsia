//! Telegram approval rendering tests (spec 110.1 task 8).

use std::sync::Arc;

use rsia_channel::telegram::TelegramIdentity;
use rsia_channel::telegram::adapter::{TelegramAdapter, TelegramAdapterConfig, TelegramClient};
use rsia_channel::{
    ApprovalCard, ApprovalCardTone, ApprovalChoice, BotId, ChannelAdapter, ChannelError,
    ConversationKey, OutboundPart, PartFormat, SendFailure, SentPart,
};
use rsia_extension::SeamFuture;
use serde_json::Value;

struct NoClient;

impl TelegramClient for NoClient {
    fn get_me(&self) -> SeamFuture<'_, Result<TelegramIdentity, ChannelError>> {
        Box::pin(async { Err(ChannelError::Unsupported) })
    }

    fn get_updates(
        &self,
        _offset: i64,
        _limit: u32,
        _timeout_secs: u32,
    ) -> SeamFuture<'_, Result<Vec<Value>, ChannelError>> {
        Box::pin(async { Err(ChannelError::Unsupported) })
    }

    fn set_my_commands(&self) -> SeamFuture<'_, Result<(), ChannelError>> {
        Box::pin(async { Err(ChannelError::Unsupported) })
    }

    fn send<'a>(
        &'a self,
        _key: &'a ConversationKey,
        _part: &'a OutboundPart,
        _reply_to: Option<&'a str>,
    ) -> SeamFuture<'a, Result<SentPart, SendFailure>> {
        Box::pin(async {
            Err(SendFailure::Permanent {
                kind: rsia_channel::SendErrorKind::Unknown,
            })
        })
    }

    fn update_message<'a>(
        &'a self,
        _key: &'a ConversationKey,
        _platform_message_id: &'a str,
        _part: &'a OutboundPart,
    ) -> SeamFuture<'a, Result<(), SendFailure>> {
        Box::pin(async {
            Err(SendFailure::Permanent {
                kind: rsia_channel::SendErrorKind::Unknown,
            })
        })
    }

    fn send_chat_action<'a>(
        &'a self,
        _key: &'a ConversationKey,
    ) -> SeamFuture<'a, Result<(), ChannelError>> {
        Box::pin(async { Err(ChannelError::Unsupported) })
    }

    fn answer_callback_query<'a>(
        &'a self,
        _id: &'a str,
    ) -> SeamFuture<'a, Result<(), ChannelError>> {
        Box::pin(async { Err(ChannelError::Unsupported) })
    }
}

fn card() -> ApprovalCard {
    ApprovalCard {
        title: "Your approval is required (tool call)".into(),
        body: "run_command ls -la\n\nValid until 12:30".into(),
        text: "Your approval is required (tool call)\nrun_command ls -la\n\
               Reply /approve a1b2 to allow once\n\
               Reply /deny a1b2 to deny\n\
               Reply /always a1b2 to always allow (writes the project rule)\n\
               Valid until 12:30"
            .into(),
        choices: vec![
            ApprovalChoice {
                label: "Allow once".into(),
                command: "/approve a1b2".into(),
            },
            ApprovalChoice {
                label: "Always allow".into(),
                command: "/always a1b2".into(),
            },
            ApprovalChoice {
                label: "Deny".into(),
                command: "/deny a1b2".into(),
            },
        ],
        tone: ApprovalCardTone::Pending,
    }
}

fn choice(label: &str, command: &str) -> ApprovalChoice {
    ApprovalChoice {
        label: label.into(),
        command: command.into(),
    }
}

fn adapter_with_buttons(buttons: bool) -> TelegramAdapter {
    TelegramAdapter::new(
        TelegramAdapterConfig {
            bot_id: BotId::new("pa"),
            approval_buttons: buttons,
        },
        Arc::new(NoClient),
    )
}

#[test]
fn the_approval_envelope_matches_the_golden() {
    let adapter = adapter_with_buttons(true);
    let part = adapter.render_approval(&card());
    assert_eq!(part.format, PartFormat::Card);
    assert_eq!(part.part_no, 1);
    assert_eq!(part.plain_text, card().text);
    assert_eq!(part.text, include_str!("golden/telegram_approval.json"));
}

#[test]
fn disabled_buttons_render_the_plain_text_byte_for_byte() {
    let part = adapter_with_buttons(false).render_approval(&card());
    assert_eq!(part.format, PartFormat::Plain);
    assert_eq!(part.text, card().text);
    assert_eq!(part.plain_text, card().text);
}

#[test]
fn a_title_and_body_are_escaped_and_keep_their_newlines() {
    let approval = ApprovalCard {
        title: "a < b".into(),
        body: "x & y\n\nz".into(),
        text: "plain".into(),
        choices: vec![choice("Allow once", "/approve a1b2")],
        tone: ApprovalCardTone::Pending,
    };
    let part = adapter_with_buttons(true).render_approval(&approval);
    let envelope: Value = serde_json::from_str(&part.text).expect("the envelope is JSON");
    let html = envelope["html"]
        .as_str()
        .expect("the envelope carries html");
    assert_eq!(html, "<b>a &lt; b</b>\n\nx &amp; y\n\nz");
    assert_eq!(part.plain_text, "plain");
}

#[test]
fn a_title_cannot_close_the_bold_wrapper() {
    let approval = ApprovalCard {
        title: "</b><i>x</i>".into(),
        body: "body".into(),
        text: "plain".into(),
        choices: vec![choice("Allow once", "/approve a1b2")],
        tone: ApprovalCardTone::Pending,
    };
    let part = adapter_with_buttons(true).render_approval(&approval);
    let envelope: Value = serde_json::from_str(&part.text).expect("the envelope is JSON");
    assert_eq!(
        envelope["html"].as_str(),
        Some("<b>&lt;/b&gt;&lt;i&gt;x&lt;/i&gt;</b>\n\nbody")
    );
}

#[test]
fn an_oversized_approval_falls_back_to_plain() {
    let approval = ApprovalCard {
        title: "title".into(),
        body: "x".repeat(5000),
        text: "plain".into(),
        choices: vec![choice("Allow once", "/approve a1b2")],
        tone: ApprovalCardTone::Pending,
    };
    let part = adapter_with_buttons(true).render_approval(&approval);
    assert_eq!(part.format, PartFormat::Plain);
    assert_eq!(part.text, "plain");
    assert_eq!(part.plain_text, "plain");
}

#[test]
fn an_empty_choice_list_renders_the_plain_text() {
    let approval = ApprovalCard {
        title: "title".into(),
        body: "body".into(),
        text: "plain".into(),
        choices: Vec::new(),
        tone: ApprovalCardTone::Pending,
    };
    let part = adapter_with_buttons(true).render_approval(&approval);
    assert_eq!(part.format, PartFormat::Plain);
    assert_eq!(part.text, "plain");
}

#[test]
fn a_terminal_card_stays_plain_on_telegram() {
    let card = card().resolved(ApprovalCardTone::Allowed, "Allowed");
    let part = adapter_with_buttons(true).render_approval(&card);
    assert_eq!(part.format, PartFormat::Plain);
    assert_eq!(part.text, card.text);
}

#[test]
fn the_keyboard_has_one_row_in_the_choice_order() {
    let part = adapter_with_buttons(true).render_approval(&card());
    let envelope: Value = serde_json::from_str(&part.text).expect("the envelope is JSON");
    assert_eq!(
        envelope["kb"],
        serde_json::json!([[
            { "text": "Allow once", "data": "/approve a1b2" },
            { "text": "Always allow", "data": "/always a1b2" },
            { "text": "Deny", "data": "/deny a1b2" },
        ]])
    );
}
