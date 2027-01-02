use std::str::FromStr;

use rsia_keymap::{ActionId, REBINDABLE};

#[test]
fn every_action_id_has_its_spec_string_in_table_order() {
    let pairs = [
        ("input.submit", ActionId::InputSubmit),
        ("input.newline", ActionId::InputNewline),
        ("input.paste", ActionId::InputPaste),
        ("view.clear", ActionId::ViewClear),
        ("app.interrupt", ActionId::AppInterrupt),
        ("app.escape", ActionId::AppEscape),
        ("help.open", ActionId::HelpOpen),
        ("todo.panel_toggle", ActionId::TodoPanelToggle),
        ("transcript.detail_cycle", ActionId::TranscriptDetailCycle),
        ("transcript.card_expand", ActionId::TranscriptCardExpand),
        ("transcript.page_older", ActionId::TranscriptPageOlder),
        ("transcript.scroll_bottom", ActionId::TranscriptScrollBottom),
        ("transcript.copy_toggle", ActionId::TranscriptCopyToggle),
        ("approval.allow_once", ActionId::ApprovalAllowOnce),
        ("approval.allow_session", ActionId::ApprovalAllowSession),
        ("approval.allow_project", ActionId::ApprovalAllowProject),
        ("approval.deny", ActionId::ApprovalDeny),
        ("input.complete", ActionId::InputComplete),
        ("picker.next", ActionId::PickerNext),
        ("picker.prev", ActionId::PickerPrev),
        ("picker.accept", ActionId::PickerAccept),
        ("picker.set_default", ActionId::PickerSetDefault),
        ("picker.cancel", ActionId::PickerCancel),
        ("input.paste_clipboard", ActionId::InputPasteClipboard),
    ];
    assert_eq!(ActionId::ALL.len(), pairs.len());
    for (index, (text, id)) in pairs.into_iter().enumerate() {
        assert_eq!(ActionId::ALL[index], id);
        assert_eq!(id.as_str(), text);
        assert!(!id.behavior().is_empty());
    }
}

#[test]
fn rebindable_lists_the_eight_table_driven_actions() {
    assert_eq!(
        REBINDABLE,
        &[
            ActionId::ViewClear,
            ActionId::HelpOpen,
            ActionId::TodoPanelToggle,
            ActionId::TranscriptDetailCycle,
            ActionId::TranscriptCardExpand,
            ActionId::TranscriptPageOlder,
            ActionId::TranscriptScrollBottom,
            ActionId::TranscriptCopyToggle,
        ]
    );
}

#[test]
fn every_action_id_string_round_trips() {
    for id in ActionId::ALL {
        assert_eq!(ActionId::from_str(id.as_str()).unwrap(), *id);
    }
}

#[test]
fn an_unknown_action_id_is_an_error() {
    assert!(ActionId::from_str("view.blur").is_err());
    assert!(ActionId::from_str("").is_err());
}
