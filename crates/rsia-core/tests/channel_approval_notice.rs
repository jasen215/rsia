#![allow(dead_code, unused_imports)]
//! The channel approval prompt is fixed and leak-free (spec 45.3 rule 5,
//! 110.2 §3.7).

use rsia_core::tools::policy::{
    ChannelApprovalNotice, render_approval_target, render_approval_title, render_channel_notice,
    render_valid_until,
};
use rsia_protocol::{ApprovalId, ApprovalKind, Timestamp};

fn fixture() -> ChannelApprovalNotice {
    ChannelApprovalNotice {
        approval_id: ApprovalId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAV")
            .expect("the fixture ulid is valid"),
        token: "a1b2".to_string(),
        kind: ApprovalKind::Tool,
        action: None,
        target: None,
        summary: None,
        deadline: Timestamp::from_millis(1_793_232_000_000),
        rememberable: true,
    }
}

#[test]
fn channel_approval_notice_direct_shows_action_and_target_but_group_hides_target() {
    let notice = ChannelApprovalNotice {
        token: "a1b2".to_string(),
        action: Some("write file".to_string()),
        target: Some("/Users/x/secret".to_string()),
        summary: Some("write /Users/x/secret".to_string()),
        ..fixture()
    };
    let dm = render_channel_notice(&notice, false);
    let group = render_channel_notice(&notice, true);
    assert!(dm.contains("write file /Users/x/secret"));
    assert!(group.contains("write file"));
    assert!(!group.contains("/Users/"));
    assert!(!group.contains("secret"));
    assert!(group.contains("/approve a1b2"));
    assert!(group.contains("Owner"));
}

#[test]
fn a_direct_private_network_prompt_carries_the_warning_but_a_group_prompt_does_not() {
    let notice = ChannelApprovalNotice {
        kind: ApprovalKind::Network,
        action: Some("network".to_owned()),
        target: Some("127.0.0.1".to_owned()),
        ..fixture()
    };
    let dm = render_channel_notice(&notice, false);
    let group = render_channel_notice(&notice, true);
    assert!(
        dm.contains("127.0.0.1 is a private-network address"),
        "{dm}"
    );
    assert!(dm.contains("ALL TCP ports"), "{dm}");
    assert!(!group.contains("127.0.0.1"), "{group}");
    assert!(!group.contains("private-network address"), "{group}");
}

fn direct_text() -> String {
    "Your approval is required (tool call)\n\
     write file /Users/x/secret\n\
     Reply /approve a1b2 to allow once\n\
     Reply /deny a1b2 to deny\n\
     Reply /always a1b2 to always allow (writes the project rule)\n\
     Valid until 08:00"
        .to_string()
}

#[test]
fn render_channel_notice_direct_is_byte_identical() {
    let notice = ChannelApprovalNotice {
        action: Some("write file".into()),
        target: Some("/Users/x/secret".into()),
        summary: Some("write /Users/x/secret".into()),
        ..fixture()
    };
    assert_eq!(render_channel_notice(&notice, false), direct_text());
    assert_eq!(
        render_approval_title(&notice, false),
        "Your approval is required (tool call)"
    );
    assert_eq!(
        render_approval_target(&notice).as_deref(),
        Some("write file /Users/x/secret")
    );
    assert_eq!(render_valid_until(notice.deadline), "Valid until 08:00");
}

#[test]
fn render_channel_notice_group_is_byte_identical() {
    let notice = ChannelApprovalNotice {
        action: Some("write file".into()),
        target: Some("/Users/x/secret".into()),
        summary: Some("write /Users/x/secret".into()),
        ..fixture()
    };
    assert_eq!(
        render_channel_notice(&notice, true),
        "Owner approval required (tool call)\n\
         write file\n\
         Reply /approve a1b2 to allow once\n\
         Reply /deny a1b2 to deny\n\
         Reply /always a1b2 to always allow (writes the project rule)\n\
         Valid until 08:00"
    );
}

#[test]
fn target_falls_back_to_summary_and_always_is_conditional() {
    let notice = ChannelApprovalNotice {
        action: None,
        target: None,
        summary: Some("run build".into()),
        rememberable: false,
        ..fixture()
    };
    assert_eq!(
        render_approval_target(&notice).as_deref(),
        Some("run build")
    );
    let text = render_channel_notice(&notice, false);
    assert!(!text.contains("/always"));
    assert!(text.contains("run build"));
}

#[test]
fn channel_approval_group_never_renders_summary_or_target() {
    let notice = ChannelApprovalNotice {
        action: None,
        summary: Some("run rm -rf /Users/x".to_string()),
        ..fixture()
    };
    let group = render_channel_notice(&notice, true);
    assert!(!group.contains("rm -rf"));
    assert!(!group.contains("/Users/"));
    assert!(group.contains("/deny a1b2"));
}
