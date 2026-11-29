//! Help overlay content generated from a binding table (spec 60.2 §3.7).

use crate::{ActionId, Binding, BindingKey, BindingScope, KeyChord};

/// The help overlay's text, one entry per line.
///
/// The content is generated from the effective `bindings` table, so a rebound
/// key shows up here without a second source of truth. One entry per primary
/// binding keeps the tail the only part a short terminal clips.
///
/// The explanatory notes come before the per-action table: a short terminal
/// clips the tail of this list, and losing a key row is cheaper than losing the
/// notes that explain approvals, the Esc ladder, and the unavailable actions.
#[must_use]
pub fn help_lines(bindings: &[Binding]) -> Vec<String> {
    build_lines(bindings)
}

const LIST_MODAL_SCOPES: [BindingScope; 4] = [
    BindingScope::SessionPicker,
    BindingScope::ModelPicker,
    BindingScope::EffortPicker,
    BindingScope::ApprovalModal,
];

fn build_lines(bindings: &[Binding]) -> Vec<String> {
    let help_open = primary_chord(bindings, ActionId::HelpOpen)
        .map_or_else(|| "F1".to_string(), |chord| chord.canonical());
    let mut lines = vec![
        format!("{help_open}/Esc close"),
        String::new(),
        "unavailable: Ctrl+D quit, Ctrl+Z suspend, Ctrl+G editor, mouse, vim mode, ? help"
            .to_string(),
        "Shift+Enter unavailable; using Alt+Enter (then Ctrl+J when Alt is unavailable)"
            .to_string(),
        "Esc: deny approval > cancel replay > close overlay > close completion > cancel turn > clear draft > nothing"
            .to_string(),
        "Enter submit · Tab complete · ↑/↓ select · Esc close".to_string(),
        "Approval: ↑/↓ select, Enter confirm, o/a/d direct".to_string(),
    ];

    let mut rows: Vec<&Binding> = bindings.iter().filter(|row| row.primary).collect();
    // Stable: rows keep table order inside and across groups.
    rows.sort_by_key(|row| {
        LIST_MODAL_SCOPES
            .iter()
            .position(|scope| *scope == row.scope)
            .unwrap_or(LIST_MODAL_SCOPES.len())
    });
    for row in rows {
        let key = match row.key {
            BindingKey::Chord(chord) => chord.canonical(),
            BindingKey::Paste => "bracketed paste".to_string(),
        };
        lines.push(format!(
            "[{}] {key} {}  {}{}",
            row.scope.as_str(),
            row.action,
            row.action.behavior(),
            aliases_for(bindings, row.action, row.scope)
        ));
    }

    lines
}

/// The primary chord bound to `action`, if the table has one.
///
/// The help overlay and the TUI's bottom hints share this lookup so both
/// surfaces always name the chord dispatch resolves through.
#[must_use]
pub fn primary_chord(bindings: &[Binding], action: ActionId) -> Option<KeyChord> {
    bindings
        .iter()
        .find(|row| row.action == action && row.primary)
        .and_then(|row| match row.key {
            BindingKey::Chord(chord) => Some(chord),
            BindingKey::Paste => None,
        })
}

/// The aliases that belong to `scope`, already formatted as a suffix.
fn aliases_for(bindings: &[Binding], id: ActionId, scope: BindingScope) -> String {
    let aliases = bindings
        .iter()
        .filter(|row| row.action == id && row.scope == scope && !row.primary)
        .filter_map(|row| match row.key {
            BindingKey::Chord(chord) => Some(chord.canonical()),
            BindingKey::Paste => None,
        })
        .collect::<Vec<_>>()
        .join(", ");
    if aliases.is_empty() {
        String::new()
    } else {
        format!(" (aliases: {aliases})")
    }
}
