//! The client-local session model override (spec 60.19 §3.6).
//!
//! The daemon's `session.model` response and its `session.model` custom event
//! are the only inputs. The override is never persisted by the client and never
//! reaches `config.toml`; it only decides what the status bar and the picker
//! title show, and what the next turn's event stream will resolve to.

use rsia_protocol::ModelSourceView;

/// The pair last reported for the attached session, when it is an override.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionModelState {
    pair: Option<(String, String)>,
    /// The overridden model's configured effort, when the picker revealed it.
    effort: Option<String>,
}

impl SessionModelState {
    /// The override pair, or `None` when the session uses a deployment layer.
    #[must_use]
    pub fn pair(&self) -> Option<&(String, String)> {
        self.pair.as_ref()
    }

    /// Records an override pair.
    pub fn set(&mut self, provider_id: String, model: String) {
        self.pair = Some((provider_id, model));
    }

    /// Records the overridden model's configured effort.
    pub fn set_display_effort(&mut self, effort: Option<String>) {
        self.effort = effort;
    }

    /// The effort to show for the override pair, preferring an explicit
    /// session effort (spec 60.20 §3.6).
    #[must_use]
    pub fn display_effort<'a>(&'a self, session_effort: Option<&'a str>) -> Option<&'a str> {
        session_effort.or(self.effort.as_deref())
    }

    /// Clears the override, falling back to the deployment display.
    pub fn clear(&mut self) {
        self.pair = None;
        self.effort = None;
    }

    /// Applies one `session.model` result or event source.
    ///
    /// Only `session_override` carries an override; every other source is the
    /// deployment layer and clears any stale local pair.
    pub fn apply(&mut self, source: ModelSourceView, provider_id: String, model: String) {
        if source == ModelSourceView::SessionOverride {
            self.set(provider_id, model);
        } else {
            self.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_non_override_source_clears_the_pair() {
        let mut state = SessionModelState::default();
        state.set("p".into(), "m".into());
        state.apply(ModelSourceView::DeploymentDefault, "p".into(), "m".into());
        assert_eq!(state.pair(), None);
    }

    #[test]
    fn a_session_override_source_keeps_the_pair() {
        let mut state = SessionModelState::default();
        state.apply(ModelSourceView::SessionOverride, "p".into(), "m".into());
        assert_eq!(state.pair(), Some(&("p".to_string(), "m".to_string())));
    }
}
