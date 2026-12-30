//! The pure channel approval prompt (spec 45.3 rule 5, 110.2 §3.7).
//!
//! A channel approval is rendered as one fixed plain-text message; the daemon
//! decides where it goes and which token it carries. The renderer is pure so
//! the group form can be asserted to never contain the display target or the
//! summary, both of which may name a host path or a command.

use rsia_protocol::{
    ApprovalDecidedPayload, ApprovalId, ApprovalKind, ApprovalRequestedPayload, Timestamp,
};

use super::types::RouteError;
use crate::tools::policy::types::ApprovalRoute;

/// Everything one channel approval prompt renders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelApprovalNotice {
    pub approval_id: ApprovalId,
    pub token: String,
    pub kind: ApprovalKind,
    /// The operation only, such as `write_file`; safe to show in a group.
    pub action: Option<String>,
    /// The concrete target, such as an absolute path. Never shown in a group.
    pub target: Option<String>,
    pub summary: Option<String>,
    pub deadline: Timestamp,
    pub rememberable: bool,
}

impl ChannelApprovalNotice {
    /// The fixed private-network warning, only when this is a network request.
    ///
    /// The warning names the host, so the Group form must not render it.
    #[must_use]
    pub fn private_warning(&self) -> Option<String> {
        (self.kind == ApprovalKind::Network)
            .then(|| {
                self.target
                    .as_deref()
                    .and_then(rsia_protocol::private_network_warning)
            })
            .flatten()
    }
}

/// The seam the daemon's approval sender uses to deliver a `Channel` route.
pub trait ChannelApprovalDelivery: Send + Sync {
    /// Delivers one `approval.requested` prompt and records its token.
    ///
    /// # Errors
    ///
    /// Returns [`RouteError::NoApprover`] when the route has no conversation
    /// and [`RouteError::SendFailed`] when the prompt cannot be enqueued or
    /// the session already holds four pending approvals.
    fn request(
        &self,
        route: &ApprovalRoute,
        payload: &ApprovalRequestedPayload,
    ) -> Result<(), RouteError>;

    /// Delivers the outcome of an approval that was answered elsewhere or by
    /// the system.
    fn decided(&self, route: &ApprovalRoute, payload: &ApprovalDecidedPayload);
}

/// The approval kind as the channel prompt names it.
fn kind_label(kind: ApprovalKind) -> &'static str {
    match kind {
        ApprovalKind::Tool => "tool call",
        ApprovalKind::Plan => "plan",
        ApprovalKind::Network => "network request",
        ApprovalKind::Other => "approval",
    }
}

/// The channel's fixed display offset: UTC+08:00.
const DEADLINE_OFFSET_MS: i64 = 8 * 60 * 60 * 1_000;

/// `HH:MM` in the channel's +08:00 display time for the deadline.
fn deadline_label(deadline: Timestamp) -> String {
    let minutes = (deadline.as_millis() + DEADLINE_OFFSET_MS)
        .div_euclid(60_000)
        .rem_euclid(24 * 60);
    format!("{:02}:{:02}", minutes / 60, minutes % 60)
}

/// The prompt's first line, naming the kind and who must decide.
///
/// A Direct notice addresses the reader; a Group notice addresses the owner,
/// because the same message is visible to every member of the conversation.
#[must_use]
pub fn render_approval_title(notice: &ChannelApprovalNotice, group: bool) -> String {
    if group {
        format!("Owner approval required ({})", kind_label(notice.kind))
    } else {
        format!("Your approval is required ({})", kind_label(notice.kind))
    }
}

/// The Direct notice's operation line, or `None` when nothing may be shown.
///
/// Composes `action target`, falling back to `action` then the summary.
/// Callers must pass a Direct notice: the Group form shows the action only and
/// must not disclose the target or the summary.
#[must_use]
pub fn render_approval_target(notice: &ChannelApprovalNotice) -> Option<String> {
    match (notice.action.as_deref(), notice.target.as_deref()) {
        (Some(action), Some(target)) => Some(format!("{action} {target}")),
        (Some(action), None) => Some(action.to_string()),
        (None, _) => notice.summary.clone(),
    }
}

/// The deadline line, such as `Valid until 08:00`.
#[must_use]
pub fn render_valid_until(deadline: Timestamp) -> String {
    format!("Valid until {}", deadline_label(deadline))
}

/// Renders one channel approval prompt.
///
/// The destination decides the form. A Direct notice composes `action target`,
/// falling back to `action` then the summary. A Group notice shows the
/// operation but never the target or the summary: the same message is visible
/// to every member, and a path or command would leak.
#[must_use]
pub fn render_channel_notice(notice: &ChannelApprovalNotice, group: bool) -> String {
    let mut text = render_approval_title(notice, group);
    text.push('\n');
    if group {
        if let Some(action) = notice.action.as_deref() {
            text.push_str(action);
            text.push('\n');
        }
    } else if let Some(line) = render_approval_target(notice) {
        text.push_str(&line);
        text.push('\n');
    }
    if !group && let Some(warning) = notice.private_warning() {
        text.push_str(&warning);
        text.push('\n');
    }
    text.push_str(&format!("Reply /approve {} to allow once\n", notice.token));
    text.push_str(&format!("Reply /deny {} to deny\n", notice.token));
    if notice.rememberable {
        text.push_str(&format!(
            "Reply /always {} to always allow (writes the project rule)\n",
            notice.token
        ));
    }
    text.push_str(&render_valid_until(notice.deadline));
    text
}

#[cfg(test)]
mod tests {
    use rsia_protocol::{ApprovalId, ApprovalKind, Timestamp};

    use super::{ChannelApprovalNotice, render_channel_notice};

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
    fn channel_approval_renderer_shows_action_but_hides_target_in_group() {
        let notice = ChannelApprovalNotice {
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
    fn channel_approval_renderer_falls_back_to_summary() {
        let notice = ChannelApprovalNotice {
            action: Some("call_tool".to_string()),
            summary: Some("run build".to_string()),
            ..fixture()
        };
        let dm = render_channel_notice(&notice, false);
        assert!(dm.contains("call_tool"));
        assert!(!dm.contains("run build"), "action wins over summary");

        let without_action = ChannelApprovalNotice {
            summary: Some("run build".to_string()),
            ..fixture()
        };
        assert!(render_channel_notice(&without_action, false).contains("run build"));
    }

    #[test]
    fn channel_approval_renderer_omits_always_when_not_rememberable() {
        let notice = ChannelApprovalNotice {
            rememberable: false,
            ..fixture()
        };
        assert!(!render_channel_notice(&notice, false).contains("/always"));
    }

    #[test]
    fn channel_approval_renderer_keeps_a_key_block_summary_off_the_direct_notice() {
        let notice = ChannelApprovalNotice {
            action: Some("run_command".to_string()),
            target: Some("rm -rf src".to_string()),
            summary: Some(
                "cwd=/work root=/ext access=read shell command level=confirm".to_string(),
            ),
            ..fixture()
        };
        let dm = render_channel_notice(&notice, false);
        assert!(dm.contains("run_command rm -rf src"), "{dm}");
        assert!(!dm.contains("cwd="), "{dm}");
        assert!(!dm.contains("root="), "{dm}");
        assert!(!dm.contains("access="), "{dm}");
        let group = render_channel_notice(&notice, true);
        assert!(group.contains("run_command"), "{group}");
        assert!(!group.contains("rm -rf src"), "{group}");
        assert!(!group.contains("cwd="), "{group}");
    }
}
