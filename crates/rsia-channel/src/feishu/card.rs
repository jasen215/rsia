//! Feishu interactive card JSON (spec 110 §3.4, 110.4).
//!
//! One markdown reply becomes one Card 2.0 with a single `markdown` element;
//! the platform renders headings, tables, and fenced code blocks itself. The
//! serialized shape is a wire contract, so the structs below are serialized in
//! declaration order and the golden file `tests/golden/card.md.json` pins it.
//!
//! An approval prompt uses a second shape, [`approval_card_json`]: a markdown
//! body followed by one button per choice. Its golden file is
//! `tests/golden/approval_card.json`.

use serde::Serialize;

use crate::{ApprovalCard, ApprovalCardTone, ApprovalChoice};

#[derive(Serialize)]
struct Card<'a> {
    schema: &'static str,
    body: CardBody<'a>,
}

#[derive(Serialize)]
struct CardBody<'a> {
    elements: Vec<CardElement<'a>>,
}

#[derive(Serialize)]
struct CardElement<'a> {
    tag: &'static str,
    content: &'a str,
}

/// Serialize `markdown` as a Card 2.0 body with one markdown element.
pub fn card_json(markdown: &str) -> String {
    let card = Card {
        schema: "2.0",
        body: CardBody {
            elements: vec![CardElement {
                tag: "markdown",
                content: markdown,
            }],
        },
    };
    // Every field is a string or a vector of strings; `to_string` for such a
    // value cannot fail because no map key or non-finite float exists.
    serde_json::to_string(&card).expect("a card of strings always serializes")
}

/// The serialized byte length of the card that would carry `markdown`.
pub fn card_len(markdown: &str) -> usize {
    card_json(markdown).len()
}

#[derive(Serialize)]
struct ApprovalWireCard<'a> {
    schema: &'static str,
    config: ApprovalConfig,
    header: ApprovalHeader<'a>,
    body: ApprovalBody<'a>,
}

#[derive(Serialize)]
struct ApprovalConfig {
    wide_screen_mode: bool,
}

#[derive(Serialize)]
struct ApprovalHeader<'a> {
    template: &'static str,
    title: PlainText<'a>,
}

#[derive(Serialize)]
struct PlainText<'a> {
    tag: &'static str,
    content: &'a str,
}

#[derive(Serialize)]
struct ApprovalBody<'a> {
    elements: Vec<ApprovalElement<'a>>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum ApprovalElement<'a> {
    Markdown(CardElement<'a>),
    Columns(ColumnSet<'a>),
}

#[derive(Serialize)]
struct ColumnSet<'a> {
    tag: &'static str,
    flex_mode: &'static str,
    columns: Vec<Column<'a>>,
}

#[derive(Serialize)]
struct Column<'a> {
    tag: &'static str,
    elements: Vec<Button<'a>>,
}

#[derive(Serialize)]
struct Button<'a> {
    tag: &'static str,
    #[serde(rename = "type")]
    kind: &'static str,
    text: PlainText<'a>,
    behaviors: Vec<Behavior<'a>>,
}

#[derive(Serialize)]
struct Behavior<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    value: BehaviorValue<'a>,
}

#[derive(Serialize)]
struct BehaviorValue<'a> {
    c: &'a str,
}

/// Serialize an approval prompt as a Card 2.0.
///
/// A pending header is orange when the prompt has choices and grey otherwise;
/// a resolved card takes its terminal colour from the tone. The body always
/// carries the markdown body; the button row appears only when there is at
/// least one choice, so a resolved card is text only.
pub fn approval_card_json(card: &ApprovalCard) -> String {
    let template = match card.tone {
        ApprovalCardTone::Pending if card.choices.is_empty() => "grey",
        ApprovalCardTone::Pending => "orange",
        ApprovalCardTone::Allowed => "green",
        ApprovalCardTone::Denied => "red",
        ApprovalCardTone::Expired => "grey",
    };
    let mut elements = vec![ApprovalElement::Markdown(CardElement {
        tag: "markdown",
        content: &card.body,
    })];
    if !card.choices.is_empty() {
        elements.push(ApprovalElement::Columns(ColumnSet {
            tag: "column_set",
            flex_mode: "stretch",
            columns: card.choices.iter().map(column).collect(),
        }));
    }
    let wire = ApprovalWireCard {
        schema: "2.0",
        config: ApprovalConfig {
            wide_screen_mode: true,
        },
        header: ApprovalHeader {
            template,
            title: PlainText {
                tag: "plain_text",
                content: &card.title,
            },
        },
        body: ApprovalBody { elements },
    };
    // Every field is a string, a bool, or a vector of those; `to_string` for
    // such a value cannot fail because no map key or non-finite float exists.
    serde_json::to_string(&wire).expect("a card of strings always serializes")
}

fn column(choice: &ApprovalChoice) -> Column<'_> {
    Column {
        tag: "column",
        elements: vec![Button {
            tag: "button",
            kind: button_type(&choice.command),
            text: PlainText {
                tag: "plain_text",
                content: &choice.label,
            },
            behaviors: vec![Behavior {
                kind: "callback",
                value: BehaviorValue { c: &choice.command },
            }],
        }],
    }
}

/// The button style the command's first token selects.
fn button_type(command: &str) -> &'static str {
    match command.split_whitespace().next() {
        Some("/approve") => "primary_filled",
        Some("/deny") => "danger_filled",
        _ => "default",
    }
}
