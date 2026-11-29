//! The effective keybinding table: startup overrides applied to the defaults.
//!
//! The daemon validates `[tui]` when it reads the config; the client repeats
//! the checks leniently so an older or misbehaving daemon can never leave the
//! TUI without a usable table. Unknown ids, fixed ids, unparsable chords, and
//! chords without `ctrl`/`alt` or a function key are skipped one row at a time;
//! an action whose every chord is invalid keeps its default rows
//! (spec 28.1 §3.6.3, §4).

use std::collections::BTreeMap;
use std::str::FromStr;

use rsia_client::Client;
use rsia_keymap::{ActionId, Binding, DEFAULT_BINDINGS, KeyChord, REBINDABLE, overlay};
use rsia_protocol::{AgentId, ConfigGetParams, ConfigGetView, TuiKeybindingsView};

use crate::theme::{ThemeChoice, ThemeMode};

/// The `[tui]` settings startup reads once: keybinding overrides, theme, and
/// the approval notification switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuiSettings {
    /// The effective keybinding table.
    pub keybindings: Vec<Binding>,
    /// The configured palette mode; `None` leaves the choice to detection.
    pub theme: Option<ThemeMode>,
    /// The `[tui] notifications` switch; a missing field means `true`.
    pub notifications: bool,
}

/// Parses the configured `tui.theme` value.
///
/// Only `dark` and `light` choose a mode. `auto` and anything else leaves the
/// choice to detection; an unrecognised value is worth a debug line because the
/// daemon should have rejected it. Matching is the shared [`ThemeChoice`]
/// normalization, so surrounding whitespace and ASCII case do not matter.
fn parse_theme(raw: Option<&str>) -> Option<ThemeMode> {
    let raw = raw?;
    match ThemeChoice::parse(raw) {
        Some(choice) => choice.explicit(),
        None => {
            tracing::debug!(value = raw, "ignoring an unknown tui.theme value");
            None
        }
    }
}

/// Builds the effective table from the daemon's `[tui]` overrides.
///
/// A missing view is the default table. Overrides replace an action's rows
/// wholesale through [`overlay`], so an overridden action loses its default
/// keys.
#[must_use]
pub fn effective_bindings(view: Option<&TuiKeybindingsView>) -> Vec<Binding> {
    let Some(view) = view else {
        return DEFAULT_BINDINGS.to_vec();
    };
    let mut overrides = BTreeMap::new();
    for (id, chords) in &view.0 {
        let Ok(action) = ActionId::from_str(id) else {
            tracing::debug!(%id, "ignoring unknown keybinding action");
            continue;
        };
        if !REBINDABLE.contains(&action) {
            tracing::debug!(%id, "ignoring fixed keybinding action");
            continue;
        }
        let parsed: Vec<KeyChord> = chords
            .iter()
            .filter_map(|text| match KeyChord::parse(text) {
                Ok(chord) if chord.is_user_bindable() => Some(chord),
                Ok(_) => {
                    tracing::debug!(
                        %text,
                        "ignoring chord without ctrl, alt, or a function key"
                    );
                    None
                }
                Err(error) => {
                    tracing::debug!(%error, %text, "ignoring invalid chord");
                    None
                }
            })
            .collect();
        if parsed.is_empty() {
            continue;
        }
        overrides.insert(action, parsed);
    }
    overlay(DEFAULT_BINDINGS, &overrides)
}

/// Fetches the deployment config once and returns its effective settings.
///
/// Any failure, including `NotImplemented` from a daemon that predates the
/// method, keeps the built-in defaults and leaves the theme to detection:
/// startup never fails over keybindings or the configured theme.
pub async fn fetch_tui(client: &Client, agent_id: &AgentId) -> TuiSettings {
    let defaults = || TuiSettings {
        keybindings: DEFAULT_BINDINGS.to_vec(),
        theme: None,
        notifications: true,
    };
    let params = ConfigGetParams {
        agent_id: agent_id.clone(),
        path: "config.toml".to_owned(),
    };
    let value = match serde_json::to_value(&params) {
        Ok(value) => match client.request("config.get", value).await {
            Ok(value) => value,
            Err(error) => {
                tracing::debug!(%error, "config.get unavailable; using default keybindings");
                return defaults();
            }
        },
        Err(error) => {
            tracing::debug!(%error, "config.get params could not be encoded");
            return defaults();
        }
    };
    match serde_json::from_value::<ConfigGetView>(value) {
        Ok(view) => TuiSettings {
            keybindings: effective_bindings(view.tui.as_ref()),
            theme: parse_theme(view.tui_theme.as_deref()),
            notifications: view.tui_notifications.unwrap_or(true),
        },
        Err(error) => {
            tracing::debug!(%error, "config.get result could not be decoded");
            defaults()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_keymap::{BindingKey, KeyName};
    use std::collections::BTreeMap;

    fn view(entries: &[(&str, &[&str])]) -> TuiKeybindingsView {
        TuiKeybindingsView(
            entries
                .iter()
                .map(|(id, chords)| {
                    (
                        (*id).to_owned(),
                        chords.iter().map(|chord| (*chord).to_owned()).collect(),
                    )
                })
                .collect::<BTreeMap<_, _>>(),
        )
    }

    #[test]
    fn no_view_keeps_the_defaults() {
        assert_eq!(effective_bindings(None), DEFAULT_BINDINGS.to_vec());
    }

    #[test]
    fn a_known_override_replaces_the_action() {
        let rows = effective_bindings(Some(&view(&[("view.clear", &["alt+l"])])));
        assert!(rows.iter().any(|row| {
            row.action == ActionId::ViewClear
                && row.primary
                && row.key == BindingKey::Chord(KeyChord::alt(KeyName::Char('l')))
        }));
        assert!(!rows.iter().any(|row| {
            row.action == ActionId::ViewClear
                && row.key == BindingKey::Chord(KeyChord::ctrl(KeyName::Char('l')))
        }));
    }

    #[test]
    fn unknown_and_fixed_ids_are_ignored() {
        let rows = effective_bindings(Some(&view(&[
            ("view.blur", &["ctrl+x"]),
            ("input.submit", &["ctrl+x"]),
        ])));
        assert_eq!(rows, DEFAULT_BINDINGS.to_vec());
    }

    #[test]
    fn an_invalid_chord_is_skipped_and_the_rest_survive() {
        let rows = effective_bindings(Some(&view(&[("view.clear", &["nope", "alt+l"])])));
        assert!(rows.iter().any(|row| {
            row.action == ActionId::ViewClear
                && row.key == BindingKey::Chord(KeyChord::alt(KeyName::Char('l')))
        }));
    }

    #[test]
    fn the_config_theme_parses_known_values_only() {
        assert_eq!(parse_theme(Some("dark")), Some(ThemeMode::Dark));
        assert_eq!(parse_theme(Some("light")), Some(ThemeMode::Light));
        assert_eq!(parse_theme(Some(" DARK ")), Some(ThemeMode::Dark));
        assert_eq!(parse_theme(Some("auto")), None);
        assert_eq!(parse_theme(Some("blue")), None);
        assert_eq!(parse_theme(None), None);
    }

    #[test]
    fn a_bare_chord_is_skipped_and_the_rest_survive() {
        let rows = effective_bindings(Some(&view(&[("view.clear", &["x", "alt+l"])])));
        assert!(rows.iter().any(|row| {
            row.action == ActionId::ViewClear
                && row.key == BindingKey::Chord(KeyChord::alt(KeyName::Char('l')))
        }));
        assert!(!rows.iter().any(|row| {
            row.action == ActionId::ViewClear
                && row.key == BindingKey::Chord(KeyChord::plain(KeyName::Char('x')))
        }));
    }
}
