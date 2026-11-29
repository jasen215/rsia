//! The model-picker overlay state and its rows.
//!
//! `/model` opens a modal list over the `config.models` snapshot the daemon
//! last sent. It keeps the whole catalogue so the renderer can group choices by
//! provider and mark the current one; nothing here is written back to the
//! daemon (that is the switch command's job, p60.17).

use ratatui::style::Style;
use ratatui::text::Line;
use rsia_protocol::{ModelCatalogView, ModelChoiceView, ModelSourceView};

use crate::view::focus_row;
use crate::view::truncate_display;

/// The header row of the picker.
const HEADER: &str = "models";
/// The row shown for a catalogue with no choices.
const NO_MODELS: &str = "  no models configured";

/// The client-local state of the open model picker.
///
/// `Default` is closed with an empty catalogue and the first choice selected,
/// so a closed picker never needs the daemon's snapshot to exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelPickerState {
    /// Whether the picker owns the content area.
    pub open: bool,
    /// The catalogue the picker was opened with.
    pub catalog: ModelCatalogView,
    /// The index of the highlighted choice.
    pub selected: usize,
}

impl Default for ModelPickerState {
    fn default() -> Self {
        Self {
            open: false,
            catalog: ModelCatalogView {
                current: None,
                source: ModelSourceView::DeploymentDefault,
                choices: Vec::new(),
            },
            selected: 0,
        }
    }
}

impl ModelPickerState {
    /// Replaces the catalogue with `catalog` and opens the picker.
    ///
    /// The selection moves to the current choice so a blind `enter` confirms
    /// the existing default; a catalogue without a current, or one whose
    /// current is not listed, starts at the first choice.
    pub fn open_catalog(&mut self, catalog: ModelCatalogView) {
        self.open_catalog_with_override(catalog, None);
    }

    /// Opens the picker with a client-derived session override (spec 60.19).
    ///
    /// The override wins as the selected row only when it is still offered by
    /// the catalogue; a stale pair leaves the catalogue's own current selected.
    pub fn open_catalog_with_override(
        &mut self,
        catalog: ModelCatalogView,
        override_pair: Option<&(String, String)>,
    ) {
        // An agent pin outranks the session layer, so the focused row stays
        // the pinned current even when a stale local override names another
        // offered model (spec 60.19 §3.5).
        let selected = if catalog.source == ModelSourceView::AgentPinned {
            catalog.current.as_ref().and_then(|current| {
                catalog
                    .choices
                    .iter()
                    .position(|choice| same_choice(choice, current))
            })
        } else {
            override_pair
                .and_then(|(provider, model)| {
                    catalog.choices.iter().position(|choice| {
                        &choice.provider_id == provider && &choice.model == model
                    })
                })
                .or_else(|| {
                    catalog.current.as_ref().and_then(|current| {
                        catalog
                            .choices
                            .iter()
                            .position(|choice| same_choice(choice, current))
                    })
                })
        }
        .unwrap_or(0);
        self.catalog = catalog;
        self.selected = selected;
        self.open = true;
    }

    /// Closes the picker and drops the catalogue.
    pub fn close(&mut self) {
        *self = Self::default();
    }

    /// Moves the selection down one choice, clamped at the last.
    pub fn next(&mut self) {
        let Some(last) = self.catalog.choices.len().checked_sub(1) else {
            return;
        };
        self.selected = (self.selected + 1).min(last);
    }

    /// Moves the selection up one choice, clamped at the first.
    pub fn previous(&mut self) {
        self.selected = self.selected.saturating_sub(1);
    }

    /// The highlighted choice, cloned for the switch request.
    #[must_use]
    pub fn accept(&self) -> Option<ModelChoiceView> {
        self.catalog.choices.get(self.selected).cloned()
    }
}

/// Whether two choices name the same model.
fn same_choice(left: &ModelChoiceView, right: &ModelChoiceView) -> bool {
    left.provider_id == right.provider_id && left.model == right.model
}

/// The display word for a catalogue source.
fn source_word(source: ModelSourceView) -> &'static str {
    match source {
        ModelSourceView::AgentPinned => "agent pinned",
        ModelSourceView::DeploymentDefault => "deployment default",
        ModelSourceView::EnvOverride => "env override",
        ModelSourceView::SessionOverride => "session override",
    }
}

/// One choice row without its indentation; `effort` and `[current]` appear
/// only when applicable.
fn choice_text(choice: &ModelChoiceView, current: Option<&ModelChoiceView>) -> String {
    let label = choice.label.as_deref().unwrap_or("none");
    let mut line = format!(
        "{}/{}  label {label}  ctx {}  out {}",
        choice.provider_id, choice.model, choice.context_window, choice.max_output_tokens
    );
    if let Some(effort) = &choice.effort {
        line.push_str(&format!("  effort {effort}"));
    }
    if current.is_some_and(|current| same_choice(current, choice)) {
        line.push_str("  [current]");
    }
    line
}

/// The picker rows at `width`, with the picker's header, provider headers, and
/// one row per choice.
///
/// A closed picker renders nothing. Below two columns only the header fits.
/// The stored selection is clamped to the choice list so a catalogue that
/// shrinks never highlights a row that is gone.
#[must_use]
pub fn model_picker_lines(state: &ModelPickerState, width: u16) -> Vec<Line<'static>> {
    model_picker_lines_with_override(state, width, None)
}

/// The picker rows with a client-derived session override (spec 60.19).
///
/// A pair the catalogue no longer offers is ignored, so the title keeps the
/// catalogue's source. An `agent_pinned` catalogue is never overridden: the
/// pin outranks the session layer.
#[must_use]
pub fn model_picker_lines_with_override(
    state: &ModelPickerState,
    width: u16,
    override_pair: Option<&(String, String)>,
) -> Vec<Line<'static>> {
    let (source, current) = resolved_catalog(state, override_pair);
    model_picker_lines_for(state, width, source, current)
}

/// The catalogue source and current row after applying a session override.
fn resolved_catalog<'a>(
    state: &'a ModelPickerState,
    override_pair: Option<&(String, String)>,
) -> (ModelSourceView, Option<&'a ModelChoiceView>) {
    if state.catalog.source == ModelSourceView::AgentPinned {
        return (state.catalog.source, state.catalog.current.as_ref());
    }
    let overridden = override_pair.and_then(|(provider, model)| {
        state
            .catalog
            .choices
            .iter()
            .find(|choice| &choice.provider_id == provider && &choice.model == model)
    });
    match overridden {
        Some(choice) => (ModelSourceView::SessionOverride, Some(choice)),
        None => (state.catalog.source, state.catalog.current.as_ref()),
    }
}

fn model_picker_lines_for(
    state: &ModelPickerState,
    width: u16,
    source: ModelSourceView,
    current: Option<&ModelChoiceView>,
) -> Vec<Line<'static>> {
    if !state.open {
        return Vec::new();
    }
    let mut lines = vec![Line::from(format!("{HEADER} ({})", source_word(source)))];
    if width < 2 {
        return lines;
    }
    let catalog = &state.catalog;
    if catalog.choices.is_empty() {
        lines.push(Line::from(NO_MODELS));
        return lines;
    }
    let selected = state.selected.min(catalog.choices.len() - 1);
    let mut provider: Option<&str> = None;
    for (index, choice) in catalog.choices.iter().enumerate() {
        if provider != Some(choice.provider_id.as_str()) {
            lines.push(Line::from(format!("  {}", choice.provider_id)));
            provider = Some(choice.provider_id.as_str());
        }
        lines.push(focus_row(
            truncate_display(&choice_text(choice, current), width.saturating_sub(2)),
            index == selected,
            Style::default(),
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_protocol::{ModelCatalogView, ModelChoiceView, ModelSourceView};

    fn choice(provider: &str, model: &str) -> ModelChoiceView {
        ModelChoiceView {
            provider_id: provider.to_string(),
            model: model.to_string(),
            label: None,
            context_window: 1_000,
            max_output_tokens: 100,
            effort: None,
            supported: Vec::new(),
            capabilities: Vec::new(),
        }
    }

    fn catalog(
        source: ModelSourceView,
        current: Option<(&str, &str)>,
        choices: &[(&str, &str)],
    ) -> ModelCatalogView {
        ModelCatalogView {
            current: current.map(|(provider, model)| choice(provider, model)),
            source,
            choices: choices
                .iter()
                .map(|(provider, model)| choice(provider, model))
                .collect(),
        }
    }

    #[test]
    fn open_catalog_selects_the_current_item() {
        let mut state = ModelPickerState::default();
        state.open_catalog(catalog(
            ModelSourceView::DeploymentDefault,
            Some(("b", "b-2")),
            &[("a", "a-1"), ("b", "b-2")],
        ));
        assert!(state.open);
        assert_eq!(state.selected, 1);
    }

    #[test]
    fn open_catalog_without_a_current_selects_the_first_choice() {
        let mut state = ModelPickerState::default();
        state.open_catalog(catalog(
            ModelSourceView::DeploymentDefault,
            None,
            &[("a", "a-1"), ("b", "b-2")],
        ));
        assert_eq!(state.selected, 0);
    }

    #[test]
    fn next_and_previous_clamp() {
        let mut state = ModelPickerState::default();
        state.open_catalog(catalog(
            ModelSourceView::DeploymentDefault,
            None,
            &[("a", "a-1"), ("b", "b-2")],
        ));
        state.next();
        state.next();
        assert_eq!(state.selected, 1);
        state.previous();
        state.previous();
        assert_eq!(state.selected, 0);
    }

    #[test]
    fn lines_group_by_provider_and_mark_the_current_item() {
        let mut state = ModelPickerState::default();
        state.open_catalog(catalog(
            ModelSourceView::AgentPinned,
            Some(("q", "n1")),
            &[("p", "m1"), ("q", "n1")],
        ));
        let lines: Vec<String> = model_picker_lines(&state, 80)
            .iter()
            .map(|line| line.to_string())
            .collect();
        assert_eq!(lines[0], "models (agent pinned)");
        let p = lines
            .iter()
            .position(|line| line.trim() == "p")
            .expect("provider p");
        let p_choice = lines
            .iter()
            .position(|line| line.contains("p/m1"))
            .expect("p choice");
        let q = lines
            .iter()
            .position(|line| line.trim() == "q")
            .expect("provider q");
        let q_choice = lines
            .iter()
            .position(|line| line.contains("q/n1"))
            .expect("q choice");
        assert!(p < p_choice && p_choice < q && q < q_choice, "{lines:?}");
        assert!(
            !lines[p_choice].starts_with(crate::view::FOCUS_PREFIX),
            "{lines:?}"
        );
        assert!(
            lines[q_choice].starts_with(crate::view::FOCUS_PREFIX),
            "the current item starts focused: {lines:?}"
        );
        assert!(
            lines[q_choice].trim_end().ends_with("[current]"),
            "{lines:?}"
        );
    }

    #[test]
    fn an_empty_catalog_renders_one_row() {
        let mut state = ModelPickerState::default();
        state.open_catalog(catalog(ModelSourceView::DeploymentDefault, None, &[]));
        let lines: Vec<String> = model_picker_lines(&state, 80)
            .iter()
            .map(|line| line.to_string())
            .collect();
        assert!(
            lines
                .iter()
                .any(|line| line.contains("no models configured"))
        );
    }

    #[test]
    fn the_focused_row_uses_the_shared_marker() {
        let mut state = ModelPickerState::default();
        state.open_catalog(catalog(
            ModelSourceView::DeploymentDefault,
            None,
            &[("a", "a-1")],
        ));
        let focused = model_picker_lines(&state, 80)
            .into_iter()
            .find(|line| line.to_string().contains("a/a-1"))
            .expect("choice row");
        assert!(focused.to_string().starts_with(crate::view::FOCUS_PREFIX));
    }
    #[test]
    fn the_title_shows_the_session_override() {
        let mut state = ModelPickerState::default();
        let pair = ("p".to_string(), "m2".to_string());
        state.open_catalog_with_override(
            catalog(
                ModelSourceView::DeploymentDefault,
                Some(("p", "m1")),
                &[("p", "m1"), ("p", "m2")],
            ),
            Some(&pair),
        );
        assert_eq!(state.selected, 1);
        let lines: Vec<String> = model_picker_lines_with_override(&state, 80, Some(&pair))
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(lines[0], "models (session override)");
        assert!(
            lines
                .iter()
                .any(|line| line.contains("p/m2") && line.contains("[current]"))
        );
    }

    #[test]
    fn an_override_missing_from_the_catalogue_keeps_the_base_source() {
        let mut state = ModelPickerState::default();
        let pair = ("p".to_string(), "gone".to_string());
        state.open_catalog_with_override(
            catalog(
                ModelSourceView::EnvOverride,
                Some(("p", "m1")),
                &[("p", "m1")],
            ),
            Some(&pair),
        );
        let lines: Vec<String> = model_picker_lines_with_override(&state, 80, Some(&pair))
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(lines[0], "models (env override)");
    }

    #[test]
    fn agent_pinned_wins_over_a_stale_override() {
        let mut state = ModelPickerState::default();
        let pair = ("p".to_string(), "m2".to_string());
        state.open_catalog_with_override(
            catalog(
                ModelSourceView::AgentPinned,
                Some(("p", "m1")),
                &[("p", "m1"), ("p", "m2")],
            ),
            Some(&pair),
        );
        let lines: Vec<String> = model_picker_lines_with_override(&state, 80, Some(&pair))
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(state.selected, 0, "the pinned row stays focused");
        assert_eq!(lines[0], "models (agent pinned)");
        assert!(
            lines
                .iter()
                .any(|line| line.contains("p/m1") && line.contains("[current]"))
        );
    }
}
