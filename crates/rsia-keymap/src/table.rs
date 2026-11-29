//! The frozen default table and its invariants (spec 60.2 §3.3, AC-1/AC-2).

use std::collections::{BTreeMap, BTreeSet};

use crate::{ActionId, Binding, BindingKey, BindingScope, KeyChord, KeyName};

/// Every default binding: the spec's K01-K15 rows, then the list-modal scopes,
/// then the aliases.
pub const DEFAULT_BINDINGS: &[Binding] = &[
    binding(
        ActionId::InputSubmit,
        BindingScope::Composer,
        KeyChord::plain(KeyName::Enter),
    ),
    binding(
        ActionId::InputNewline,
        BindingScope::Composer,
        KeyChord::shift(KeyName::Enter),
    ),
    Binding {
        action: ActionId::InputPaste,
        key: BindingKey::Paste,
        scope: BindingScope::Composer,
        primary: true,
    },
    binding(
        ActionId::ViewClear,
        BindingScope::Global,
        KeyChord::ctrl(KeyName::Char('l')),
    ),
    binding(
        ActionId::AppInterrupt,
        BindingScope::Global,
        KeyChord::ctrl(KeyName::Char('c')),
    ),
    binding(
        ActionId::AppEscape,
        BindingScope::Global,
        KeyChord::plain(KeyName::Esc),
    ),
    binding(
        ActionId::HelpOpen,
        BindingScope::Global,
        KeyChord::plain(KeyName::Function(1)),
    ),
    binding(
        ActionId::TodoPanelToggle,
        BindingScope::Global,
        KeyChord::ctrl(KeyName::Char('t')),
    ),
    binding(
        ActionId::TranscriptDetailCycle,
        BindingScope::Transcript,
        KeyChord::ctrl(KeyName::Char('o')),
    ),
    binding(
        ActionId::TranscriptCardExpand,
        BindingScope::Transcript,
        KeyChord::alt(KeyName::Char('e')),
    ),
    binding(
        ActionId::TranscriptPageOlder,
        BindingScope::Transcript,
        KeyChord::alt(KeyName::Char('p')),
    ),
    binding(
        ActionId::TranscriptScrollBottom,
        BindingScope::Transcript,
        KeyChord::alt(KeyName::Char('g')),
    ),
    binding(
        ActionId::TranscriptCopyToggle,
        BindingScope::CopyMode,
        KeyChord::alt(KeyName::Char('y')),
    ),
    binding(
        ActionId::ApprovalAllowOnce,
        BindingScope::ApprovalModal,
        KeyChord::plain(KeyName::Char('o')),
    ),
    binding(
        ActionId::ApprovalAllowSession,
        BindingScope::ApprovalModal,
        KeyChord::plain(KeyName::Char('s')),
    ),
    binding(
        ActionId::ApprovalAllowProject,
        BindingScope::ApprovalModal,
        KeyChord::plain(KeyName::Char('a')),
    ),
    binding(
        ActionId::ApprovalDeny,
        BindingScope::ApprovalModal,
        KeyChord::plain(KeyName::Char('d')),
    ),
    binding(
        ActionId::PickerNext,
        BindingScope::ApprovalModal,
        KeyChord::plain(KeyName::Down),
    ),
    binding(
        ActionId::PickerPrev,
        BindingScope::ApprovalModal,
        KeyChord::plain(KeyName::Up),
    ),
    binding(
        ActionId::PickerAccept,
        BindingScope::ApprovalModal,
        KeyChord::plain(KeyName::Enter),
    ),
    binding(
        ActionId::InputComplete,
        BindingScope::Composer,
        KeyChord::plain(KeyName::Tab),
    ),
    binding(
        ActionId::PickerNext,
        BindingScope::SessionPicker,
        KeyChord::plain(KeyName::Down),
    ),
    binding(
        ActionId::PickerPrev,
        BindingScope::SessionPicker,
        KeyChord::plain(KeyName::Up),
    ),
    binding(
        ActionId::PickerAccept,
        BindingScope::SessionPicker,
        KeyChord::plain(KeyName::Enter),
    ),
    binding(
        ActionId::PickerCancel,
        BindingScope::SessionPicker,
        KeyChord::plain(KeyName::Esc),
    ),
    binding(
        ActionId::PickerNext,
        BindingScope::ModelPicker,
        KeyChord::plain(KeyName::Down),
    ),
    binding(
        ActionId::PickerPrev,
        BindingScope::ModelPicker,
        KeyChord::plain(KeyName::Up),
    ),
    binding(
        ActionId::PickerAccept,
        BindingScope::ModelPicker,
        KeyChord::plain(KeyName::Enter),
    ),
    binding(
        ActionId::PickerSetDefault,
        BindingScope::ModelPicker,
        KeyChord::plain(KeyName::Char('s')),
    ),
    binding(
        ActionId::PickerCancel,
        BindingScope::ModelPicker,
        KeyChord::plain(KeyName::Esc),
    ),
    binding(
        ActionId::PickerNext,
        BindingScope::EffortPicker,
        KeyChord::plain(KeyName::Down),
    ),
    binding(
        ActionId::PickerPrev,
        BindingScope::EffortPicker,
        KeyChord::plain(KeyName::Up),
    ),
    binding(
        ActionId::PickerAccept,
        BindingScope::EffortPicker,
        KeyChord::plain(KeyName::Enter),
    ),
    binding(
        ActionId::PickerCancel,
        BindingScope::EffortPicker,
        KeyChord::plain(KeyName::Esc),
    ),
    // `input.newline` aliases: each alias is an independent binding row.
    Binding {
        action: ActionId::InputNewline,
        key: BindingKey::Chord(KeyChord::alt(KeyName::Enter)),
        scope: BindingScope::Composer,
        primary: false,
    },
    Binding {
        action: ActionId::InputNewline,
        key: BindingKey::Chord(KeyChord::ctrl(KeyName::Char('j'))),
        scope: BindingScope::Composer,
        primary: false,
    },
    // Spec 70.1 K20: the clipboard paste action is a fixed key, like
    // `input.paste`; it never enters `REBINDABLE`.
    binding(
        ActionId::InputPasteClipboard,
        BindingScope::Composer,
        KeyChord::ctrl(KeyName::Char('v')),
    ),
];

const fn binding(action: ActionId, scope: BindingScope, chord: KeyChord) -> Binding {
    Binding {
        action,
        key: BindingKey::Chord(chord),
        scope,
        primary: true,
    }
}

/// Applies user overrides to the default table.
///
/// An overridden action loses every default row; its replacement rows are
/// emitted where its first default row stood, in the override array's order.
/// The first replacement is primary and the rest are aliases; every
/// replacement inherits the scope of the default row it replaces. Actions
/// without an override keep their default rows unchanged.
#[must_use]
pub fn overlay(
    defaults: &[Binding],
    overrides: &BTreeMap<ActionId, Vec<KeyChord>>,
) -> Vec<Binding> {
    let mut rows = Vec::with_capacity(defaults.len());
    let mut emitted = BTreeSet::new();
    for row in defaults {
        let Some(chords) = overrides.get(&row.action) else {
            rows.push(*row);
            continue;
        };
        if !emitted.insert(row.action) {
            continue;
        }
        for (index, chord) in chords.iter().enumerate() {
            rows.push(Binding {
                action: row.action,
                key: BindingKey::Chord(*chord),
                scope: row.scope,
                primary: index == 0,
            });
        }
    }
    rows
}

/// One violated invariant.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Violation {
    /// An `ActionId` has no row at all.
    MissingAction(ActionId),
    /// An action has more than one primary row inside one scope. The same
    /// action may be primary in several scopes, because a scope is part of a
    /// binding's identity (spec 60.15 §3.2).
    DuplicatePrimary {
        action: ActionId,
        scope: BindingScope,
    },
    /// Two rows in the same dispatch layer bind the same chord.
    DuplicateChord {
        scope: BindingScope,
        first: ActionId,
        second: ActionId,
        chord: KeyChord,
    },
    /// A non-editor scope binds an unmodified printable key.
    BarePrintable {
        action: ActionId,
        scope: BindingScope,
        chord: KeyChord,
    },
    /// The approval modal binds something other than `o`/`s`/`a`/`d` or the
    /// three structural list keys `up`/`down`/`enter`.
    UnsupportedApprovalKey { action: ActionId, chord: KeyChord },
    /// The model picker binds something other than `s` or the four structural
    /// list keys `up`/`down`/`enter`/`esc`.
    UnsupportedModelPickerKey { action: ActionId, chord: KeyChord },
    /// The effort picker binds something other than `up`/`down`/`enter`/`esc`.
    UnsupportedEffortPickerKey { action: ActionId, chord: KeyChord },
}

/// Checks the table's invariants. Pure and total: every violation is reported,
/// sorted, and deduplicated so the result is stable.
#[must_use]
pub fn validate(bindings: &[Binding]) -> Vec<Violation> {
    let mut violations = Vec::new();

    for id in ActionId::ALL {
        if !bindings.iter().any(|row| row.action == *id) {
            violations.push(Violation::MissingAction(*id));
            continue;
        }
        let mut scopes: Vec<BindingScope> = Vec::new();
        for row in bindings
            .iter()
            .filter(|row| row.action == *id && row.primary)
        {
            if scopes.contains(&row.scope) {
                violations.push(Violation::DuplicatePrimary {
                    action: *id,
                    scope: row.scope,
                });
            } else {
                scopes.push(row.scope);
            }
        }
    }

    for (index, row) in bindings.iter().enumerate() {
        let BindingKey::Chord(chord) = row.key else {
            continue;
        };
        if let Some(other) = bindings[index + 1..]
            .iter()
            .find(|other| layer(other.scope) == layer(row.scope) && other.key == row.key)
        {
            violations.push(Violation::DuplicateChord {
                scope: row.scope,
                first: row.action,
                second: other.action,
                chord,
            });
        }
        match row.scope {
            BindingScope::Global
            | BindingScope::Composer
            | BindingScope::Transcript
            | BindingScope::SessionPicker => {
                if chord.key.is_printable() && !chord.ctrl && !chord.alt && !chord.shift {
                    violations.push(Violation::BarePrintable {
                        action: row.action,
                        scope: row.scope,
                        chord,
                    });
                }
            }
            // Copy mode is an exclusive input layer: its printable keys only
            // exist while the mode is open, so they never leak into the
            // editor or the global table (spec 60.2 §3.4 rule 1).
            BindingScope::CopyMode => {}
            BindingScope::ModelPicker => {
                let allowed = !chord.ctrl
                    && !chord.alt
                    && !chord.shift
                    && (matches!(chord.key, KeyName::Char('s'))
                        || matches!(
                            chord.key,
                            KeyName::Up | KeyName::Down | KeyName::Enter | KeyName::Esc
                        ));
                if !allowed {
                    violations.push(Violation::UnsupportedModelPickerKey {
                        action: row.action,
                        chord,
                    });
                }
            }
            BindingScope::ApprovalModal => {
                let allowed = !chord.ctrl
                    && !chord.alt
                    && !chord.shift
                    && (matches!(chord.key, KeyName::Char('o' | 's' | 'a' | 'd'))
                        || matches!(chord.key, KeyName::Up | KeyName::Down | KeyName::Enter));
                if !allowed {
                    violations.push(Violation::UnsupportedApprovalKey {
                        action: row.action,
                        chord,
                    });
                }
            }
            BindingScope::EffortPicker => {
                let allowed = !chord.ctrl
                    && !chord.alt
                    && !chord.shift
                    && matches!(
                        chord.key,
                        KeyName::Up | KeyName::Down | KeyName::Enter | KeyName::Esc
                    );
                if !allowed {
                    violations.push(Violation::UnsupportedEffortPickerKey {
                        action: row.action,
                        chord,
                    });
                }
            }
        }
    }

    violations.sort();
    violations.dedup();
    violations
}

/// The dispatch layer a scope belongs to. `Global`, `Transcript`, and
/// `CopyMode` share the bottom layer, so a duplicate there is a real conflict.
const fn layer(scope: BindingScope) -> u8 {
    match scope {
        BindingScope::Global | BindingScope::Transcript | BindingScope::CopyMode => 0,
        BindingScope::Composer => 1,
        BindingScope::ApprovalModal => 2,
        BindingScope::SessionPicker => 3,
        BindingScope::ModelPicker => 4,
        BindingScope::EffortPicker => 5,
    }
}
