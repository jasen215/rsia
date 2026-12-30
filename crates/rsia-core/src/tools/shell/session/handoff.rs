//! Subagent session handoff seams (spec 52.9 §3 rules 2, 3, 8 and 9).
//!
//! A registered subagent may hand one of its running process sessions to its
//! direct parent Session. The provider resolves the parent outside the
//! registry lock through [`HandoffParents`]; the registry itself only checks
//! ownership, status, and the parent's active limit under its table lock.

use rsia_protocol::SessionId;

/// The most characters the handoff purpose keeps in the audit and the notice
/// (spec 52.9 §3 rule 3).
pub const HANDOFF_NOTE_LIMIT_CHARS: usize = 500;

/// Resolves the direct parent Session a registered subagent may hand a
/// process session to (spec 52.9 §3 rule 2).
///
/// The implementation returns the parent only when the caller is a registered
/// subagent (`origin = "subagent"` and a non-empty `parent_session_id`) and
/// the parent Session exists and is not archived. Every other case returns
/// `None`, which the provider reports as `forbidden`.
pub trait HandoffParents: Send + Sync {
    /// The direct parent Session of `caller`, when `caller` may hand off.
    fn handoff_parent(&self, caller: SessionId) -> Option<SessionId>;
}

/// Cuts an already-redacted handoff purpose to the notice and audit limit
/// (spec 52.9 §3 rule 3): at most [`HANDOFF_NOTE_LIMIT_CHARS`] characters,
/// keeping the start with a trailing `...` when it was cut.
#[must_use]
pub fn handoff_excerpt(redacted: &str) -> String {
    if redacted.chars().count() <= HANDOFF_NOTE_LIMIT_CHARS {
        return redacted.to_owned();
    }
    let keep = HANDOFF_NOTE_LIMIT_CHARS - 3;
    let head: String = redacted.chars().take(keep).collect();
    format!("{head}...")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_note_is_kept_verbatim() {
        assert_eq!(handoff_excerpt("run the dev server"), "run the dev server");
        let exact = "a".repeat(HANDOFF_NOTE_LIMIT_CHARS);
        assert_eq!(handoff_excerpt(&exact), exact);
    }

    #[test]
    fn a_long_note_is_cut_to_the_limit_with_a_trailing_ellipsis() {
        let long = "b".repeat(HANDOFF_NOTE_LIMIT_CHARS + 40);
        let excerpt = handoff_excerpt(&long);
        assert_eq!(excerpt.chars().count(), HANDOFF_NOTE_LIMIT_CHARS);
        assert!(excerpt.ends_with("..."));
        assert_eq!(
            excerpt.chars().filter(|c| *c == 'b').count(),
            HANDOFF_NOTE_LIMIT_CHARS - 3
        );
    }
}
