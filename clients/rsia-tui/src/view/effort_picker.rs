//! The effort-picker overlay state and its rows (spec 60.20 §3.2).

use ratatui::style::Style;
use ratatui::text::Line;
use rsia_protocol::EffortSourceView;

use crate::view::focus_row;
use crate::view::truncate_display;

/// The header row of the picker.
const HEADER: &str = "effort";
/// The row shown when the model exposes no levels at all.
const NO_LEVELS: &str = "  no effort levels configured";

/// What the picker was opened with: the allowed levels and the current one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EffortPickerData {
    /// The levels to show, in canonical order.
    pub levels: Vec<String>,
    /// The level the session currently runs, when one is marked.
    pub current: Option<String>,
    /// Whether the current level is a session override or the model default.
    pub source: EffortSourceView,
}

/// The client-local state of the open effort picker.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EffortPickerState {
    /// Whether the picker owns the content area.
    pub open: bool,
    /// The data the picker was opened with.
    pub data: EffortPickerData,
    /// The index of the highlighted level.
    pub selected: usize,
}

impl EffortPickerState {
    /// Opens the picker on `data`, selecting the current level when it is
    /// listed and the first row otherwise.
    pub fn open_data(&mut self, data: EffortPickerData) {
        self.selected = data
            .current
            .as_ref()
            .and_then(|current| data.levels.iter().position(|level| level == current))
            .unwrap_or(0);
        self.data = data;
        self.open = true;
    }

    /// Closes the picker and drops its data.
    pub fn close(&mut self) {
        *self = Self::default();
    }

    /// Moves the selection down one level, clamped at the last.
    pub fn next(&mut self) {
        let Some(last) = self.data.levels.len().checked_sub(1) else {
            return;
        };
        self.selected = (self.selected + 1).min(last);
    }

    /// Moves the selection up one level, clamped at the first.
    pub fn previous(&mut self) {
        self.selected = self.selected.saturating_sub(1);
    }

    /// The highlighted level, cloned for the switch request.
    #[must_use]
    pub fn accept(&self) -> Option<String> {
        self.data.levels.get(self.selected).cloned()
    }
}

/// The display word for a source.
const fn source_word(source: EffortSourceView) -> &'static str {
    match source {
        EffortSourceView::SessionOverride => "session override",
        EffortSourceView::ModelDefault => "model default",
    }
}

/// The picker rows at `width`; a closed picker renders nothing.
#[must_use]
pub fn effort_picker_lines(state: &EffortPickerState, width: u16) -> Vec<Line<'static>> {
    if !state.open {
        return Vec::new();
    }
    let mut lines = vec![Line::from(format!(
        "{HEADER} ({})",
        source_word(state.data.source)
    ))];
    if width < 2 {
        return lines;
    }
    if state.data.levels.is_empty() {
        lines.push(Line::from(NO_LEVELS));
        return lines;
    }
    let selected = state.selected.min(state.data.levels.len() - 1);
    for (index, level) in state.data.levels.iter().enumerate() {
        let mut text = level.clone();
        if state.data.current.as_deref() == Some(level.as_str()) {
            text.push_str("  [current]");
        }
        lines.push(focus_row(
            truncate_display(&text, width.saturating_sub(2)),
            index == selected,
            Style::default(),
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_picker_lists_only_supported_levels_in_order() {
        let mut state = EffortPickerState::default();
        state.open_data(EffortPickerData {
            levels: vec!["off".into(), "high".into()],
            current: Some("high".into()),
            source: EffortSourceView::SessionOverride,
        });
        let lines: Vec<String> = effort_picker_lines(&state, 80)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(lines[0], "effort (session override)");
        assert_eq!(lines[1].trim(), "off");
        assert_eq!(
            lines[2].trim().trim_start_matches('›').trim(),
            "high  [current]"
        );
        assert!(!lines.iter().any(|line| line.contains("medium")));
    }

    #[test]
    fn the_picker_marks_the_default_when_the_override_is_stale() {
        let mut state = EffortPickerState::default();
        state.open_data(EffortPickerData {
            levels: vec!["off".into(), "low".into()],
            current: Some("low".into()),
            source: EffortSourceView::ModelDefault,
        });
        assert_eq!(state.accept(), Some("low".to_string()));
    }

    #[test]
    fn a_closed_picker_renders_nothing() {
        assert!(effort_picker_lines(&EffortPickerState::default(), 80).is_empty());
    }
}
