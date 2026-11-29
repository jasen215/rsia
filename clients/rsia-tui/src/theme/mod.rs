//! The semantic terminal theme: palettes, global installation, and test overrides.
//!
//! Rendering reads [`theme()`] as a value copy; the palette lives in
//! [`palette`]. Production code installs a theme in exactly three places: the
//! interactive loop startup, the session `Ready` handler, and `/theme`.
//! [`revision()`] changes on every install so caches that depend on the theme
//! (the markdown cache) cannot reuse a frame drawn under older colours.
//!
//! Tests install a thread-local override with [`install_for_test`] so parallel
//! render tests never observe each other's themes.

pub mod detect;
pub mod palette;

use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{RwLock, RwLockReadGuard};

use ratatui::style::{Color, Modifier, Style};

pub use detect::{BackgroundProbe, Environment};
pub use palette::contrast;

/// The shared low-emphasis hint style: default colours with the dim modifier.
#[must_use]
pub fn hint_style() -> Style {
    Style::default().add_modifier(Modifier::DIM)
}

/// The light or dark palette family. `auto` is `None`, not a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeMode {
    /// The dark palette.
    Dark,
    /// The light palette.
    Light,
}

impl ThemeMode {
    /// The lower-case name used by the `/theme` status line.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }
}

/// A parsed `/theme` or `tui.theme` choice: `auto` or one explicit mode.
///
/// `auto` is a choice, not an absence: it means "clear the explicit mode and
/// follow detection". [`ThemeChoice::explicit`] is the value every installer
/// consumes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeChoice {
    /// Follow the detected terminal background.
    Auto,
    /// Force one palette family.
    Mode(ThemeMode),
}

impl ThemeChoice {
    /// Parses `auto`, `dark`, or `light`, trimming and ignoring ASCII case.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "dark" => Some(Self::Mode(ThemeMode::Dark)),
            "light" => Some(Self::Mode(ThemeMode::Light)),
            _ => None,
        }
    }

    /// The explicit mode to install; `None` means auto.
    #[must_use]
    pub const fn explicit(self) -> Option<ThemeMode> {
        match self {
            Self::Auto => None,
            Self::Mode(mode) => Some(mode),
        }
    }

    /// The lower-case name used by the `/theme` status line.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Mode(mode) => mode.as_str(),
        }
    }
}

/// The terminal's colour capability, as resolved once at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorMode {
    /// Emit RGB and named ANSI colours.
    TrueColor,
    /// Every token is `Color::Reset`; selection uses `REVERSED`.
    NoColor,
}

/// Where the active theme came from. Used only for the `/theme` status line and
/// tests; behaviour branches on [`explicit`] and the palette's `color_mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeSource {
    /// An environment variable chose the theme.
    Env,
    /// The user changed the theme in this session (`/theme`).
    Session,
    /// The configured `tui.theme` supplied the mode.
    Config,
    /// The startup OS/terminal detection supplied the mode.
    Detected,
    /// Nothing chose a theme and the light default applied.
    Fallback,
}

/// The resolved semantic tokens for one theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Theme {
    /// The palette family. `NoColor` themes carry a nominal mode.
    pub mode: ThemeMode,
    /// Whether colours may be emitted at all.
    pub color_mode: ColorMode,
    /// Low-emphasis hints and the composer leader.
    pub muted: Color,
    /// In-progress, selected, and link-like highlights.
    pub accent: Color,
    /// Tool successes and completed todos.
    pub success: Color,
    /// Cancellations, rejections, and waits.
    pub warning: Color,
    /// Failures and errors.
    pub error: Color,
    /// Background of user messages and the input block.
    pub surface_bg: Color,
    /// Text on [`Theme::surface_bg`].
    pub surface_fg: Color,
    /// Opaque background of panels and overlays.
    pub overlay_bg: Color,
    /// Text on [`Theme::overlay_bg`].
    pub overlay_fg: Color,
    /// Selection background.
    pub selection_bg: Color,
    /// Selected text.
    pub selection_fg: Color,
}

/// The full outcome of startup theme resolution.
///
/// Defined here so [`install_startup`] can be typed without the detection
/// module; `theme::detect` resolves and returns this value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedTheme {
    /// The tokens to install.
    pub theme: Theme,
    /// The explicit user choice; `None` means auto.
    pub explicit: Option<ThemeMode>,
    /// What the terminal/OS reported; `None` when undetectable.
    pub detected: Option<ThemeMode>,
    /// The label describing how `explicit`/`theme` were chosen.
    pub source: ThemeSource,
}

#[derive(Debug, Clone, Copy)]
struct State {
    theme: Theme,
    explicit: Option<ThemeMode>,
    detected: Option<ThemeMode>,
    source: ThemeSource,
}

static STATE: RwLock<State> = RwLock::new(State {
    theme: Theme::light(),
    explicit: None,
    detected: None,
    source: ThemeSource::Fallback,
});

static REVISION: AtomicU64 = AtomicU64::new(0);

thread_local! {
    /// A test-local state that shadows the global state for this thread.
    static OVERRIDE: RefCell<Option<State>> = const { RefCell::new(None) };
}

/// The active theme for this thread.
#[must_use]
pub fn theme() -> Theme {
    active().theme
}

/// The user's explicit mode; `None` means auto.
#[must_use]
pub fn explicit() -> Option<ThemeMode> {
    active().explicit
}

/// The label describing how the active theme was chosen.
#[must_use]
pub fn source() -> ThemeSource {
    active().source
}

/// What the terminal reported at startup, or `None` when undetectable.
#[must_use]
pub fn detected() -> Option<ThemeMode> {
    active().detected
}

/// A counter bumped on every install, including test overrides.
#[must_use]
pub fn revision() -> u64 {
    REVISION.load(Ordering::SeqCst)
}

/// The theme for an explicit choice, detection result, and colour capability.
///
/// `NoColor` always yields [`Theme::plain`]; otherwise an explicit choice wins
/// over detection, which wins over the light fallback.
#[must_use]
pub fn resolve(
    explicit: Option<ThemeMode>,
    detected: Option<ThemeMode>,
    color_mode: ColorMode,
) -> Theme {
    if color_mode == ColorMode::NoColor {
        return Theme::plain();
    }
    match explicit.or(detected).unwrap_or(ThemeMode::Light) {
        ThemeMode::Light => Theme::light(),
        ThemeMode::Dark => Theme::dark(),
    }
}

/// Resolve against the current detection and colour mode, install, and return it.
pub fn apply(explicit: Option<ThemeMode>, source: ThemeSource) -> Theme {
    let current = active();
    let resolved = resolve(explicit, current.detected, current.theme.color_mode);
    write(State {
        theme: resolved,
        explicit,
        detected: current.detected,
        source,
    });
    resolved
}

/// Apply the configured mode when nothing else has chosen one.
///
/// Returns whether the palette mode changed. A `None` configuration, a
/// `NoColor` terminal, or an existing explicit choice writes nothing. The
/// explicit mode is still recorded when the resolved mode already matches, so
/// `/theme` without an argument reports the configured value rather than auto.
pub fn apply_config(configured: Option<ThemeMode>) -> bool {
    let Some(configured) = configured else {
        return false;
    };
    let current = active();
    if current.theme.color_mode == ColorMode::NoColor || current.explicit.is_some() {
        return false;
    }
    let changed = current.theme.mode != configured;
    let resolved = resolve(Some(configured), current.detected, current.theme.color_mode);
    write(State {
        theme: resolved,
        explicit: Some(configured),
        detected: current.detected,
        source: ThemeSource::Config,
    });
    changed
}

/// Install a theme, keeping the current detection result.
///
/// A [`ThemeTestGuard`] override makes this write the thread-local state;
/// otherwise it writes the process-global state. Both bump [`revision()`].
pub fn install(theme: Theme, explicit: Option<ThemeMode>, source: ThemeSource) {
    let current = active();
    write(State {
        theme,
        explicit,
        detected: current.detected,
        source,
    });
}

/// Install every column of a startup resolution in one step.
pub fn install_startup(resolved: &ResolvedTheme) {
    write(State {
        theme: resolved.theme,
        explicit: resolved.explicit,
        detected: resolved.detected,
        source: resolved.source,
    });
}

/// Install a thread-local override for the duration of the returned guard.
///
/// The detection result is cleared, matching a fresh screen.
#[must_use = "the guard restores the previous theme on drop"]
pub fn install_for_test(
    theme: Theme,
    explicit: Option<ThemeMode>,
    source: ThemeSource,
) -> ThemeTestGuard {
    install_for_test_detected(theme, explicit, None, source)
}

/// Install a thread-local override with an explicit detection result.
#[must_use = "the guard restores the previous theme on drop"]
pub fn install_for_test_detected(
    theme: Theme,
    explicit: Option<ThemeMode>,
    detected: Option<ThemeMode>,
    source: ThemeSource,
) -> ThemeTestGuard {
    let previous = OVERRIDE.with(|cell| *cell.borrow());
    OVERRIDE.with(|cell| {
        *cell.borrow_mut() = Some(State {
            theme,
            explicit,
            detected,
            source,
        });
    });
    REVISION.fetch_add(1, Ordering::SeqCst);
    ThemeTestGuard { previous }
}

/// Restores the thread-local state that was active before a test install.
#[derive(Debug)]
#[must_use = "dropping the guard restores the previous theme"]
pub struct ThemeTestGuard {
    previous: Option<State>,
}

impl Drop for ThemeTestGuard {
    fn drop(&mut self) {
        OVERRIDE.with(|cell| {
            *cell.borrow_mut() = self.previous;
        });
        REVISION.fetch_add(1, Ordering::SeqCst);
    }
}

fn active() -> State {
    if let Some(state) = OVERRIDE.with(|cell| *cell.borrow()) {
        return state;
    }
    *read_global()
}

fn read_global() -> RwLockReadGuard<'static, State> {
    // The state is plain data with no invariant to maintain under poisoning, so
    // a poisoned lock still holds the last good value.
    STATE
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn write(next: State) {
    let mut local = false;
    OVERRIDE.with(|cell| {
        if let Some(slot) = cell.borrow_mut().as_mut() {
            *slot = next;
            local = true;
        }
    });
    if !local {
        *STATE
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
    }
    REVISION.fetch_add(1, Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_prefers_explicit_then_detected_then_light() {
        assert_eq!(
            resolve(None, None, ColorMode::TrueColor).mode,
            ThemeMode::Light
        );
        assert_eq!(
            resolve(None, Some(ThemeMode::Dark), ColorMode::TrueColor).mode,
            ThemeMode::Dark
        );
        assert_eq!(
            resolve(
                Some(ThemeMode::Light),
                Some(ThemeMode::Dark),
                ColorMode::TrueColor
            )
            .mode,
            ThemeMode::Light
        );
        assert_eq!(
            resolve(Some(ThemeMode::Dark), None, ColorMode::NoColor).color_mode,
            ColorMode::NoColor
        );
    }

    #[test]
    fn theme_choice_parses_three_values_and_reports_auto() {
        assert_eq!(
            ThemeChoice::parse("  DARK "),
            Some(ThemeChoice::Mode(ThemeMode::Dark))
        );
        assert_eq!(
            ThemeChoice::parse("light"),
            Some(ThemeChoice::Mode(ThemeMode::Light))
        );
        assert_eq!(ThemeChoice::parse("auto"), Some(ThemeChoice::Auto));
        assert_eq!(ThemeChoice::parse("blue"), None);
        assert_eq!(ThemeChoice::Auto.explicit(), None);
        assert_eq!(ThemeChoice::Auto.as_str(), "auto");
        assert_eq!(
            ThemeChoice::Mode(ThemeMode::Dark).explicit(),
            Some(ThemeMode::Dark)
        );
    }

    #[test]
    fn apply_writes_the_session_source_and_uses_detected_for_auto() {
        let _guard = install_for_test_detected(
            Theme::light(),
            Some(ThemeMode::Light),
            Some(ThemeMode::Dark),
            ThemeSource::Config,
        );
        let resolved = apply(None, ThemeSource::Session);
        assert_eq!(resolved.mode, ThemeMode::Dark);
        assert_eq!(explicit(), None);
        assert_eq!(source(), ThemeSource::Session);
    }

    #[test]
    fn config_applies_only_without_an_explicit_choice() {
        let _guard = install_for_test_detected(
            Theme::light(),
            None,
            Some(ThemeMode::Light),
            ThemeSource::Detected,
        );
        assert!(apply_config(Some(ThemeMode::Dark)));
        assert_eq!(theme().mode, ThemeMode::Dark);
        assert_eq!(explicit(), Some(ThemeMode::Dark));
        assert_eq!(source(), ThemeSource::Config);
        assert!(!apply_config(Some(ThemeMode::Light)));
        assert_eq!(theme().mode, ThemeMode::Dark);
    }

    #[test]
    fn config_never_restores_color_under_no_color() {
        let _guard = install_for_test(Theme::plain(), None, ThemeSource::Fallback);
        assert!(!apply_config(Some(ThemeMode::Dark)));
        assert_eq!(theme().color_mode, ColorMode::NoColor);
        assert_eq!(explicit(), None);
    }

    #[test]
    fn the_test_guard_installs_locally_bumps_revision_and_restores() {
        let before = revision();
        let guard = install_for_test(Theme::dark(), Some(ThemeMode::Dark), ThemeSource::Session);
        assert_eq!(theme().mode, ThemeMode::Dark);
        assert_eq!(explicit(), Some(ThemeMode::Dark));
        assert_eq!(source(), ThemeSource::Session);
        assert!(revision() > before);
        let during = revision();
        drop(guard);
        assert_eq!(theme().mode, ThemeMode::Light);
        assert!(revision() > during);
    }
}
