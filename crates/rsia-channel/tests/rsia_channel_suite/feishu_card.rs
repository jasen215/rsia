use rsia_channel::feishu::card::approval_card_json;
use rsia_channel::{ApprovalCard, ApprovalCardTone, ApprovalChoice};
use serde_json::Value;

fn card() -> ApprovalCard {
    ApprovalCard {
        title: "Your approval is required (tool call)".into(),
        body: "run_command ls -la\n\nValid until 12:30".into(),
        text: "full plain text".into(),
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

#[test]
fn approval_card_matches_the_golden() {
    let gold = include_str!("golden/approval_card.json");
    assert_eq!(approval_card_json(&card()), gold.trim_end());
}

#[test]
fn an_allowed_resolution_matches_the_golden() {
    let resolved = card().resolved(ApprovalCardTone::Allowed, "Allowed");
    assert_eq!(
        approval_card_json(&resolved),
        include_str!("golden/approval_card_resolved.json").trim_end()
    );
    let value: Value = serde_json::from_str(&approval_card_json(&resolved)).expect("valid json");
    assert_eq!(value["header"]["template"], "green");
    assert_eq!(value["body"]["elements"].as_array().unwrap().len(), 1);
    assert!(
        value["body"]["elements"][0]["content"]
            .as_str()
            .expect("markdown content")
            .contains("Allowed")
    );
}

#[test]
fn denied_and_expired_resolutions_use_red_and_grey() {
    let denied = card().resolved(ApprovalCardTone::Denied, "Denied");
    let denied: Value = serde_json::from_str(&approval_card_json(&denied)).expect("valid json");
    assert_eq!(denied["header"]["template"], "red");

    let expired = card().resolved(ApprovalCardTone::Expired, "void");
    let expired: Value = serde_json::from_str(&approval_card_json(&expired)).expect("valid json");
    assert_eq!(expired["header"]["template"], "grey");
}

#[test]
fn empty_choices_omit_the_column_set_and_use_grey() {
    let rendered = approval_card_json(&ApprovalCard {
        choices: Vec::new(),
        ..card()
    });
    let value: Value = serde_json::from_str(&rendered).expect("valid json");
    assert_eq!(value["header"]["template"], "grey");
    assert_eq!(value["body"]["elements"].as_array().unwrap().len(), 1);
}

#[test]
fn button_types_follow_the_command() {
    let rendered = approval_card_json(&card());
    let value: Value = serde_json::from_str(&rendered).expect("valid json");
    let buttons = value["body"]["elements"][1]["columns"].as_array().unwrap();
    assert_eq!(buttons[0]["elements"][0]["type"], "primary_filled");
    assert_eq!(buttons[1]["elements"][0]["type"], "default");
    assert_eq!(buttons[2]["elements"][0]["type"], "danger_filled");
}
