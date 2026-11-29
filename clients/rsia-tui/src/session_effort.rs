//! The client-local session effort override (spec 60.20 §3.6).
//!
//! The daemon's `session.effort` response and its `session.effort` custom event
//! are the only inputs. The override is never persisted by the client and never
//! reaches `config.toml`; it only decides what the status bar and the effort
//! picker show.

use rsia_protocol::{EFFORT_LEVELS, EffortSourceView};

/// The level last reported for the attached session, when it is an override.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionEffortState {
    level: Option<String>,
}

impl SessionEffortState {
    /// The override level, or `None` when the session uses the model default.
    #[must_use]
    pub fn level(&self) -> Option<&str> {
        self.level.as_deref()
    }

    /// Records an override level.
    pub fn set(&mut self, level: &str) {
        if EFFORT_LEVELS.contains(&level) {
            self.level = Some(level.to_string());
        }
    }

    /// Clears the override, falling back to the model default.
    pub fn clear(&mut self) {
        self.level = None;
    }

    /// Applies one `session.effort` result or event source.
    ///
    /// Only `session_override` carries an override; every other source is the
    /// model default and clears any stale local level.
    pub fn apply(&mut self, source: EffortSourceView, level: Option<&str>) {
        if let (EffortSourceView::SessionOverride, Some(level)) = (source, level)
            && EFFORT_LEVELS.contains(&level)
        {
            self.level = Some(level.to_string());
            return;
        }
        self.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_model_default_source_clears_the_override() {
        let mut state = SessionEffortState::default();
        state.set("high");
        state.apply(EffortSourceView::ModelDefault, Some("low"));
        assert_eq!(state.level(), None);
    }

    #[test]
    fn a_session_override_source_keeps_the_level() {
        let mut state = SessionEffortState::default();
        state.apply(EffortSourceView::SessionOverride, Some("high"));
        assert_eq!(state.level(), Some("high"));
    }

    #[test]
    fn an_unknown_level_is_ignored() {
        let mut state = SessionEffortState::default();
        state.set("maximum");
        assert_eq!(state.level(), None);
    }

    #[test]
    fn an_unknown_override_clears_rather_than_keeping_a_stale_level() {
        let mut state = SessionEffortState::default();
        state.set("high");
        state.apply(EffortSourceView::SessionOverride, Some("maximum"));
        assert_eq!(state.level(), None);
    }
}
