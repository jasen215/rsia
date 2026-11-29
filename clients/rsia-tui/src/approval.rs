//! The approval modal's render snapshot and its input guards.
//!
//! A single press of `a` allows the offered rule in the project scope; there is
//! no second activation. Two guards keep a held or duplicated key from deciding
//! twice: the same chord's next press inside [`APPROVAL_CHORD_DEBOUNCE`] is
//! ignored, and once the modal closes the same chord stays swallowed for
//! [`APPROVAL_CLOSE_GUARD`]. The clock is a parameter so a paused tokio clock
//! can test both windows without sleeping.

use std::time::Duration;

use rsia_keymap::KeyChord;
use rsia_protocol::ApprovalId;
use rsia_ui_model::InteractionView;
use tokio::time::Instant;

/// The option id the daemon uses for the project-scope rule.
pub const ALWAYS_ALLOW_OPTION: &str = "always_allow";

/// The option id the daemon uses for the session-scope rule.
pub const ALLOW_SESSION_OPTION: &str = "allow_session";

/// How long a repeated press of the same chord counts as one activation.
pub const APPROVAL_CHORD_DEBOUNCE: Duration = Duration::from_millis(75);

/// How long the chord that closed the modal stays swallowed.
pub const APPROVAL_CLOSE_GUARD: Duration = Duration::from_millis(300);

/// Whether the pending interaction offers a persistent project rule.
#[must_use]
pub fn can_remember(view: &InteractionView) -> bool {
    project_option(view).is_some()
}

/// Whether the pending interaction offers a session rule.
#[must_use]
pub fn can_remember_session(view: &InteractionView) -> bool {
    session_option(view).is_some()
}

/// The label of the `always_allow` option: the server's rule summary.
#[must_use]
pub fn project_label(view: &InteractionView) -> Option<&str> {
    project_option(view).map(|option| option.label.as_str())
}

fn project_option(view: &InteractionView) -> Option<&rsia_ui_model::InteractionOption> {
    view.options
        .iter()
        .find(|option| option.id == ALWAYS_ALLOW_OPTION)
}

fn session_option(view: &InteractionView) -> Option<&rsia_ui_model::InteractionOption> {
    view.options
        .iter()
        .find(|option| option.id == ALLOW_SESSION_OPTION)
}

/// The focused choice in the approval modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApprovalFocus {
    /// Allow this request once.
    #[default]
    AllowOnce,
    /// Allow the offered rule for this session.
    AllowSession,
    /// Allow the offered rule in the project scope.
    AllowProject,
    /// Deny the request.
    Deny,
}

impl ApprovalFocus {
    /// The next choice in the visual order once, session, project, deny,
    /// skipping the two rule rows the daemon did not offer.
    #[must_use]
    pub const fn next(self, project: bool, session: bool) -> Self {
        match self {
            Self::AllowOnce if session => Self::AllowSession,
            Self::AllowOnce if project => Self::AllowProject,
            Self::AllowSession if project => Self::AllowProject,
            Self::AllowOnce | Self::AllowSession | Self::AllowProject => Self::Deny,
            Self::Deny => Self::Deny,
        }
    }

    /// The previous choice in the same order, skipping absent rule rows.
    #[must_use]
    pub const fn prev(self, project: bool, session: bool) -> Self {
        match self {
            Self::Deny if project => Self::AllowProject,
            Self::Deny if session => Self::AllowSession,
            Self::Deny => Self::AllowOnce,
            Self::AllowProject if session => Self::AllowSession,
            Self::AllowProject | Self::AllowSession | Self::AllowOnce => Self::AllowOnce,
        }
    }

    /// This focus when the option exists, otherwise the default focus.
    #[must_use]
    pub const fn available(self, project: bool, session: bool) -> Self {
        match self {
            Self::AllowSession if !session => Self::AllowOnce,
            Self::AllowProject if !project => Self::AllowOnce,
            other => other,
        }
    }
}

/// Drops the same chord's presses that fall inside the debounce window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ApprovalPress {
    last: Option<(KeyChord, Instant)>,
}

impl ApprovalPress {
    /// Whether this press counts, recording it when it does.
    ///
    /// A dropped press never moves the window, so a held key that repeats
    /// inside one window keeps counting once until the original press ages out.
    pub fn allows(&mut self, chord: KeyChord, now: Instant) -> bool {
        if let Some((previous, at)) = self.last
            && previous == chord
            && now.saturating_duration_since(at) < APPROVAL_CHORD_DEBOUNCE
        {
            return false;
        }
        self.last = Some((chord, now));
        true
    }
}

/// What the approval renderer needs. Derived from `Running`; never authoritative.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApprovalPresentation {
    /// The focused choice.
    pub focus: ApprovalFocus,
    /// The approval id the current focus belongs to. Local only.
    pub focus_for: Option<ApprovalId>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_keymap::KeyName;
    use rsia_ui_model::{InteractionOption, InteractionTone};

    fn a() -> KeyChord {
        KeyChord::plain(KeyName::Char('a'))
    }

    fn b() -> KeyChord {
        KeyChord::plain(KeyName::Char('b'))
    }

    fn interaction(with_project: bool) -> InteractionView {
        let mut options = vec![
            InteractionOption {
                id: "allow_once".to_string(),
                label: "allow once".to_string(),
                tone: None,
            },
            InteractionOption {
                id: "deny".to_string(),
                label: "deny".to_string(),
                tone: Some(InteractionTone::Danger),
            },
        ];
        if with_project {
            options.insert(
                1,
                InteractionOption {
                    id: ALWAYS_ALLOW_OPTION.to_string(),
                    label: "always allow cargo test (this project)".to_string(),
                    tone: None,
                },
            );
        }
        InteractionView {
            id: "interaction-1".to_string(),
            title: "Approve".to_string(),
            detail: String::new(),
            options,
            can_remember: None,
            can_remember_session: None,
            suggestions: Vec::new(),
            display: None,
        }
    }

    fn interaction_with_options(ids: &[&str]) -> InteractionView {
        InteractionView {
            id: "interaction-1".to_string(),
            title: "Approve".to_string(),
            detail: String::new(),
            options: ids
                .iter()
                .map(|id| InteractionOption {
                    id: (*id).to_string(),
                    label: (*id).to_string(),
                    tone: None,
                })
                .collect(),
            can_remember: None,
            can_remember_session: None,
            suggestions: Vec::new(),
            display: None,
        }
    }

    #[test]
    fn focus_moves_once_then_session_then_project_then_deny() {
        assert_eq!(
            ApprovalFocus::AllowOnce.next(true, true),
            ApprovalFocus::AllowSession
        );
        assert_eq!(
            ApprovalFocus::AllowSession.next(true, true),
            ApprovalFocus::AllowProject
        );
        assert_eq!(
            ApprovalFocus::AllowOnce.next(true, false),
            ApprovalFocus::AllowProject
        );
        assert_eq!(
            ApprovalFocus::AllowOnce.next(false, true),
            ApprovalFocus::AllowSession
        );
        assert_eq!(
            ApprovalFocus::AllowOnce.next(false, false),
            ApprovalFocus::Deny
        );
    }

    #[test]
    fn the_session_option_is_identified_by_id() {
        let view = interaction_with_options(&["allow_once", "allow_session", "deny"]);
        assert!(can_remember_session(&view));
    }

    #[test]
    fn focus_moves_without_wrapping_and_skips_a_missing_project_option() {
        assert_eq!(
            ApprovalFocus::AllowOnce.next(true, false),
            ApprovalFocus::AllowProject
        );
        assert_eq!(
            ApprovalFocus::AllowProject.next(true, false),
            ApprovalFocus::Deny
        );
        assert_eq!(ApprovalFocus::Deny.next(true, false), ApprovalFocus::Deny);
        assert_eq!(
            ApprovalFocus::Deny.prev(true, false),
            ApprovalFocus::AllowProject
        );
        assert_eq!(
            ApprovalFocus::AllowProject.prev(true, false),
            ApprovalFocus::AllowOnce
        );
        assert_eq!(
            ApprovalFocus::AllowOnce.prev(true, false),
            ApprovalFocus::AllowOnce
        );

        assert_eq!(
            ApprovalFocus::AllowOnce.next(false, false),
            ApprovalFocus::Deny
        );
        assert_eq!(
            ApprovalFocus::Deny.prev(false, false),
            ApprovalFocus::AllowOnce
        );
        assert_eq!(
            ApprovalFocus::AllowProject.available(false, false),
            ApprovalFocus::AllowOnce
        );
        assert_eq!(
            ApprovalFocus::AllowSession.available(false, false),
            ApprovalFocus::AllowOnce
        );
    }

    #[test]
    fn the_project_option_is_identified_by_id_not_by_position() {
        let view = interaction(true);
        assert!(can_remember(&view));
        assert_eq!(
            project_label(&view),
            Some("always allow cargo test (this project)")
        );
        let view = interaction(false);
        assert!(!can_remember(&view));
        assert_eq!(project_label(&view), None);
    }

    #[test]
    fn the_same_chord_inside_seventy_five_milliseconds_counts_once() {
        let start = Instant::now();
        let mut press = ApprovalPress::default();
        assert!(press.allows(a(), start));
        assert!(!press.allows(a(), start + Duration::from_millis(74)));
        assert!(press.allows(a(), start + Duration::from_millis(76)));
        assert!(press.allows(b(), start + Duration::from_millis(77)));
    }

    #[test]
    fn the_debounce_boundary_is_exclusive() {
        let start = Instant::now();
        let mut press = ApprovalPress::default();
        assert!(press.allows(a(), start));
        assert!(!press.allows(
            a(),
            start + APPROVAL_CHORD_DEBOUNCE - Duration::from_millis(1)
        ));
        assert!(press.allows(a(), start + APPROVAL_CHORD_DEBOUNCE));
    }

    #[test]
    fn a_dropped_press_does_not_move_the_window() {
        let start = Instant::now();
        let mut press = ApprovalPress::default();
        assert!(press.allows(a(), start));
        assert!(!press.allows(a(), start + Duration::from_millis(74)));
        // Still measured from the accepted press, so it is allowed again.
        assert!(press.allows(a(), start + Duration::from_millis(75)));
    }
}
