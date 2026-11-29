//! Typed `[tui]` configuration (spec 28.1).
//!
//! Keybinding overrides are validated while the document is deserialized, so a
//! bad binding fails with the dotted field the user wrote. `TuiKeybindings` is
//! the single validation point: the daemon and the TUI both consume the same
//! canonical strings.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};
use serde_yaml_ng::Value;

use rsia_keymap::{ActionId, DEFAULT_BINDINGS, KeyChord, REBINDABLE, Violation, overlay, validate};

/// The `[tui]` table of the deployment document (spec 28.1, 60.24).
///
/// `keybindings` defaults to an empty override map when the table omits it.
/// `notifications` defaults to `true` and is omitted when true, so only an
/// explicit `false` survives normalization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TuiConfig {
    /// An absent field is an empty override map. Serializing an empty map
    /// omits the field, so a reserialized default stays a valid document
    /// (an explicit empty table is still rejected on the way in).
    #[serde(default, skip_serializing_if = "TuiKeybindings::is_empty")]
    pub keybindings: TuiKeybindings,

    /// The colour theme. Absent means `auto`, which also folds into absence
    /// during normalization so `[tui] theme = "auto"` hashes like no table.
    #[serde(
        default,
        deserialize_with = "deserialize_theme",
        skip_serializing_if = "TuiTheme::is_auto"
    )]
    pub theme: TuiTheme,

    /// Whether the approval modal raises a desktop notification (spec 60.24).
    /// Defaults to true. A `true` value is omitted on the wire and folded into
    /// absence by `normalize_tui`, so only an explicit `false` is stored.
    #[serde(
        default = "notifications_default",
        deserialize_with = "deserialize_notifications",
        skip_serializing_if = "notifications_is_default"
    )]
    pub notifications: bool,
}

impl Default for TuiConfig {
    fn default() -> Self {
        Self {
            keybindings: TuiKeybindings::default(),
            theme: TuiTheme::default(),
            notifications: notifications_default(),
        }
    }
}

fn notifications_is_default(value: &bool) -> bool {
    *value
}

fn notifications_default() -> bool {
    true
}

/// Deserializes `notifications` and names the dotted field on failure.
fn deserialize_notifications<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    bool::deserialize(deserializer)
        .map_err(|_| D::Error::custom("tui.notifications: expected a boolean"))
}

/// The TUI colour theme (spec 28.1).
///
/// `Auto` follows the terminal's light or dark background. The value domain is
/// fixed; an unknown spelling is rejected with the accepted values named.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TuiTheme {
    /// Follow the terminal background.
    #[default]
    Auto,
    /// A dark background palette.
    Dark,
    /// A light background palette.
    Light,
}

impl TuiTheme {
    /// Whether the theme follows the terminal background.
    ///
    /// Takes `&self` so it doubles as the `skip_serializing_if` predicate
    /// without cloning.
    #[must_use]
    pub const fn is_auto(&self) -> bool {
        matches!(self, Self::Auto)
    }

    /// The canonical lowercase spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }
}

impl<'de> Deserialize<'de> for TuiTheme {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "auto" => Ok(Self::Auto),
            "dark" => Ok(Self::Dark),
            "light" => Ok(Self::Light),
            _ => Err(D::Error::custom("expected auto, dark, or light")),
        }
    }
}

/// Deserializes `theme` and names the dotted field on failure.
///
/// The enum's own error text stays value-domain only; this adapter adds the
/// path that the deployment loader surfaces through `ConfigError::field`.
fn deserialize_theme<'de, D: Deserializer<'de>>(deserializer: D) -> Result<TuiTheme, D::Error> {
    TuiTheme::deserialize(deserializer)
        .map_err(|_| D::Error::custom("tui.theme: expected auto, dark, or light"))
}

/// Per-action key overrides, keyed by the action's dotted id.
///
/// Values are canonical chord strings, in binding order: the first is primary
/// and the rest are aliases. Deserialization validates every override, so a
/// successfully constructed value is always safe to feed to `overlay`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[serde(transparent)]
pub struct TuiKeybindings(pub BTreeMap<String, Vec<String>>);

impl TuiKeybindings {
    /// Whether no action is overridden.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<'de> Deserialize<'de> for TuiKeybindings {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        expand_keybindings(value)
            .map(Self)
            .map_err(D::Error::custom)
    }
}

/// Flattens the two accepted spellings into dotted action ids and validates
/// every override against the keymap's default table.
fn expand_keybindings(value: Value) -> Result<BTreeMap<String, Vec<String>>, String> {
    if !matches!(value, Value::Mapping(_)) {
        return Err("tui.keybindings: expected a table of actions to chords".to_owned());
    }
    let mut flattened = BTreeMap::new();
    flatten("tui.keybindings", &value, &mut flattened)?;
    if flattened.is_empty() {
        return Err(EMPTY_KEYBINDINGS.to_owned());
    }

    let mut result = BTreeMap::new();
    let mut typed = BTreeMap::new();
    for (path, value) in flattened {
        let id = path
            .strip_prefix("tui.keybindings.")
            .expect("flatten only emits paths under `tui.keybindings`");
        let action =
            ActionId::from_str(id).map_err(|_| format!("{path}: unknown action id `{id}`"))?;
        if !REBINDABLE.contains(&action) {
            return Err(format!("{path}: action `{id}` is fixed in this version"));
        }

        let raws = value_as_strings(&path, value)?;
        if raws.is_empty() || (raws.len() == 1 && is_unbinding(&raws[0])) {
            return Err(format!(
                "{path}: unbinding is not supported; bind the action to another key instead"
            ));
        }

        let mut seen = BTreeSet::new();
        let mut chords = Vec::with_capacity(raws.len());
        let mut canonicals = Vec::with_capacity(raws.len());
        for raw in raws {
            let chord = KeyChord::parse(&raw).map_err(|error| format!("{path}: {error}"))?;
            if !chord.is_user_bindable() {
                return Err(format!(
                    "{path}: `{raw}` must include ctrl or alt, or be a function key"
                ));
            }
            let canonical = chord.canonical();
            if !seen.insert(canonical.clone()) {
                return Err(format!("{path}: `{canonical}` is listed more than once"));
            }
            chords.push(chord);
            canonicals.push(canonical);
        }

        result.insert(action.as_str().to_owned(), canonicals);
        typed.insert(action, chords);
    }

    let rows = overlay(DEFAULT_BINDINGS, &typed);
    for violation in validate(&rows) {
        let Violation::DuplicateChord {
            first,
            second,
            chord,
            ..
        } = violation
        else {
            continue;
        };
        let (id, other) = if typed.contains_key(&first) {
            (first, second)
        } else if typed.contains_key(&second) {
            (second, first)
        } else {
            continue;
        };
        return Err(format!(
            "tui.keybindings.{}: conflict with `{}` on `{}`",
            id.as_str(),
            other.as_str(),
            chord.canonical()
        ));
    }

    Ok(result)
}

const EMPTY_KEYBINDINGS: &str = "tui.keybindings: at least one keybinding is required";

/// Recursively expands nested tables into dotted paths.
fn flatten(path: &str, value: &Value, out: &mut BTreeMap<String, Value>) -> Result<(), String> {
    match value {
        Value::Mapping(mapping) => {
            for (name, child) in mapping {
                let Some(name) = name.as_str() else {
                    return Err(format!("{path}: expected a string key"));
                };
                flatten(&format!("{path}.{name}"), child, out)?;
            }
            Ok(())
        }
        Value::String(_) | Value::Sequence(_) => {
            if out.insert(path.to_owned(), value.clone()).is_some() {
                return Err(format!("{path}: declared more than once"));
            }
            Ok(())
        }
        _ => Err(expected_string_or_array(path)),
    }
}

/// Accepts a single chord or an array of chords.
fn value_as_strings(path: &str, value: Value) -> Result<Vec<String>, String> {
    match value {
        Value::String(text) => Ok(vec![text]),
        Value::Sequence(items) => items
            .into_iter()
            .map(|item| match item {
                Value::String(text) => Ok(text),
                _ => Err(expected_string_or_array(path)),
            })
            .collect(),
        _ => Err(expected_string_or_array(path)),
    }
}

fn expected_string_or_array(path: &str) -> String {
    format!("{path}: expected a string or a non-empty array of strings")
}

fn is_unbinding(text: &str) -> bool {
    matches!(
        text.trim().to_ascii_lowercase().as_str(),
        "none" | "off" | "disabled"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<TuiKeybindings, String> {
        serde_yaml_ng::from_str::<TuiKeybindings>(text).map_err(|error| error.to_string())
    }

    #[test]
    fn nested_and_flat_forms_produce_the_same_overrides() {
        let nested = parse("todo:\n  panel_toggle: ctrl+x\n").unwrap();
        let flat = parse("\"todo.panel_toggle\": ctrl+x\n").unwrap();
        assert_eq!(nested, flat);
        assert_eq!(nested.0["todo.panel_toggle"], vec!["ctrl+x".to_string()]);
    }

    #[test]
    fn arrays_keep_order_and_canonicalize() {
        let parsed = parse("transcript:\n  card_expand: [Control+E, alt+e, F2]\n").unwrap();
        assert_eq!(
            parsed.0["transcript.card_expand"],
            vec!["ctrl+e".to_string(), "alt+e".to_string(), "F2".to_string()]
        );
    }

    #[test]
    fn an_explicit_empty_table_is_rejected() {
        assert!(parse("{}").unwrap_err().contains("at least one"));
    }

    #[test]
    fn tui_config_defaults_when_keybindings_are_absent() {
        let config: TuiConfig = serde_yaml_ng::from_str("{}").unwrap();
        assert_eq!(config.keybindings, TuiKeybindings::default());
    }

    #[test]
    fn tui_config_rejects_a_present_empty_keybindings_table() {
        let error = serde_yaml_ng::from_str::<TuiConfig>("keybindings: {}\n").unwrap_err();
        assert!(error.to_string().contains("at least one"), "{error}");
    }

    #[test]
    fn an_empty_tui_config_round_trips_without_a_keybindings_table() {
        let text = serde_yaml_ng::to_string(&TuiConfig::default()).expect("an empty config writes");
        assert_eq!(text.trim(), "{}");
        let config: TuiConfig = serde_yaml_ng::from_str(&text).expect("the default reads back");
        assert_eq!(config, TuiConfig::default());
    }

    #[test]
    fn tui_config_rejects_unknown_fields() {
        let error = serde_yaml_ng::from_str::<TuiConfig>("colours: {}\n").unwrap_err();
        assert!(error.to_string().contains("unknown field"), "{error}");
    }

    #[test]
    fn unbinding_spellings_are_rejected() {
        for text in [
            "view:\n  clear: []\n",
            "view:\n  clear: none\n",
            "view:\n  clear: disabled\n",
        ] {
            let error = parse(text).unwrap_err();
            assert!(error.contains("tui.keybindings.view.clear"), "{error}");
            assert!(error.contains("unbinding"), "{error}");
        }
    }

    #[test]
    fn unknown_and_fixed_actions_are_rejected() {
        let unknown = parse("view:\n  blur: ctrl+x\n").unwrap_err();
        assert!(unknown.starts_with("tui.keybindings.view.blur:"));
        assert!(unknown.contains("unknown action"));

        let fixed = parse("input:\n  submit: ctrl+x\n").unwrap_err();
        assert!(fixed.starts_with("tui.keybindings.input.submit:"));
        assert!(fixed.contains("fixed"));
    }

    #[test]
    fn bare_and_shift_only_chords_are_rejected() {
        for text in ["view:\n  clear: x\n", "view:\n  clear: shift+x\n"] {
            let error = parse(text).unwrap_err();
            assert!(error.contains("ctrl or alt"), "{error}");
        }
        for text in [
            "view:\n  clear: ctrl+x\n",
            "view:\n  clear: alt+x\n",
            "view:\n  clear: F2\n",
        ] {
            assert!(parse(text).is_ok(), "{text}");
        }
    }

    #[test]
    fn malformed_chords_and_duplicates_are_rejected() {
        assert!(
            parse("view:\n  clear: \"\"\n")
                .unwrap_err()
                .contains("empty")
        );
        assert!(
            parse("view:\n  clear: ctrl+nope\n")
                .unwrap_err()
                .contains("unknown key token")
        );
        assert!(
            parse("view:\n  clear: ctrl+\n")
                .unwrap_err()
                .contains("unknown key token")
        );
        assert!(
            parse("view:\n  clear: ctrl+ctrl+x\n")
                .unwrap_err()
                .contains("duplicate")
        );
        assert!(
            parse("view:\n  clear: [ctrl+x, Control+X]\n")
                .unwrap_err()
                .contains("more than once")
        );
    }

    #[test]
    fn conflicts_with_default_bindings_name_both_actions_and_the_chord() {
        let error = parse("view:\n  clear: ctrl+t\n").unwrap_err();
        assert!(error.starts_with("tui.keybindings.view.clear:"), "{error}");
        assert!(error.contains("todo.panel_toggle"), "{error}");
        assert!(error.contains("ctrl+t"), "{error}");
    }
}
