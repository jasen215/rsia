//! Startup theme detection: the terminal background, `COLORFGBG`, and the
//! environment variables that force a mode.
//!
//! Detection answers "light or dark?" once, at startup. Precedence is the
//! explicit startup choice ([`crate::RunOptions::theme`]) or `RSIA_THEME`, then
//! the terminal background (OSC 11), then `COLORFGBG`, then the light fallback.
//! The configured `[tui] theme` arrives later, at `Ready`.

use std::io::IsTerminal;
use std::sync::Arc;
use std::time::Duration;

use crate::theme::{self, ColorMode, ResolvedTheme, ThemeChoice, ThemeMode, ThemeSource};

/// How long a background query may take before startup gives up on it.
const PROBE_TIMEOUT: Duration = Duration::from_millis(120);

/// Something that can report the terminal background colour as 8-bit RGB.
pub trait BackgroundProbe: Send + Sync {
    /// The terminal background, or `None` when it cannot be read.
    fn background(&self) -> Option<(u8, u8, u8)>;
}

/// The production probe: asks the terminal with OSC 11 when both standard
/// streams are TTYs.
#[derive(Debug, Clone, Copy)]
pub struct PlatformProbe;

impl BackgroundProbe for PlatformProbe {
    fn background(&self) -> Option<(u8, u8, u8)> {
        if !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
            return None;
        }
        let mut options = terminal_colorsaurus::QueryOptions::default();
        options.timeout = PROBE_TIMEOUT;
        terminal_colorsaurus::background_color(options)
            .ok()
            .map(|color| color.scale_to_8bit())
    }
}

/// The process environment values that influence theme resolution.
///
/// Constructed directly in tests so they never read or write process globals.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Environment {
    /// `NO_COLOR`: when present and non-empty, colours are disabled.
    pub no_color: Option<String>,
    /// `TERM`: `dumb` disables colours.
    pub term: Option<String>,
    /// `RSIA_THEME`: `dark`, `light`, or `auto`.
    pub rsia_theme: Option<String>,
    /// `COLORFGBG`: `fg;bg` ANSI indices, as set by some terminals.
    pub colorfgbg: Option<String>,
}

/// Reads the theme-related environment variables once.
#[must_use]
pub fn environment() -> Environment {
    Environment {
        no_color: std::env::var("NO_COLOR").ok(),
        term: std::env::var("TERM").ok(),
        rsia_theme: std::env::var("RSIA_THEME").ok(),
        colorfgbg: std::env::var("COLORFGBG").ok(),
    }
}

/// The colour capability implied by `NO_COLOR` and `TERM`.
#[must_use]
pub fn color_mode(environment: &Environment) -> ColorMode {
    let no_color = environment
        .no_color
        .as_deref()
        .is_some_and(|value| !value.is_empty());
    let dumb = environment.term.as_deref() == Some("dumb");
    if no_color || dumb {
        ColorMode::NoColor
    } else {
        ColorMode::TrueColor
    }
}

/// Parses a `dark`/`light` theme name, case-insensitively. `auto` is `None`.
#[must_use]
pub fn parse_theme_value(raw: &str) -> Option<ThemeMode> {
    ThemeChoice::parse(raw).and_then(ThemeChoice::explicit)
}

/// Parses `COLORFGBG` (`fg;bg` ANSI indices) into the background's mode.
///
/// Only the last field matters. ANSI 0-6 and 8 are dark, 7 and 9-15 light.
#[must_use]
pub fn parse_colorfgbg(raw: &str) -> Option<ThemeMode> {
    let background = raw.rsplit(';').next()?.trim();
    let index: u8 = background.parse().ok()?;
    match index {
        0..=6 | 8 => Some(ThemeMode::Dark),
        7 | 9..=15 => Some(ThemeMode::Light),
        _ => None,
    }
}

/// Classifies an RGB background by perceived lightness.
#[must_use]
pub fn mode_from_rgb(rgb: (u8, u8, u8)) -> ThemeMode {
    let (r, g, b) = rgb;
    let color = terminal_colorsaurus::Color::rgb(
        u16::from(r) * 257,
        u16::from(g) * 257,
        u16::from(b) * 257,
    );
    if color.perceived_lightness() > 0.5 {
        ThemeMode::Light
    } else {
        ThemeMode::Dark
    }
}

/// Resolves the startup theme from the explicit choice, environment, and probe.
///
/// `options_theme` is the explicit startup seam (`RunOptions.theme`; the CLI
/// passes `None`), and it wins over `RSIA_THEME`.
/// Probing happens only for auto themes on a colour terminal, `probe` first and
/// then [`PlatformProbe`] when `allow_platform_probe` is set. A failed, silent,
/// or timed-out probe falls back to `COLORFGBG` and finally to light.
pub async fn resolve_startup(
    environment: &Environment,
    options_theme: Option<ThemeMode>,
    probe: Option<Arc<dyn BackgroundProbe>>,
    allow_platform_probe: bool,
) -> ResolvedTheme {
    let color_mode = color_mode(environment);
    let env_theme = environment.rsia_theme.as_deref().and_then(parse_env_theme);
    let explicit = options_theme.or(env_theme);

    let mut attempted_probe = false;
    let mut detected = None;
    if explicit.is_none() && color_mode == ColorMode::TrueColor {
        // An injected probe runs inline and without the timeout: it is a test
        // double whose timing the test controls, and `spawn_blocking` plus a
        // virtual-time timeout would race the blocking pool's scheduling
        // whenever the suite runs under load. The hard timeout guards only
        // the real `PlatformProbe`.
        if let Some(probe) = probe {
            attempted_probe = true;
            detected = probe.background().map(mode_from_rgb);
        } else if allow_platform_probe {
            attempted_probe = true;
            detected = probe_background(Arc::new(PlatformProbe))
                .await
                .map(mode_from_rgb);
        }
    }

    if attempted_probe && detected.is_none() {
        detected = environment.colorfgbg.as_deref().and_then(parse_colorfgbg);
    }

    let source = if explicit.is_some() {
        ThemeSource::Env
    } else if detected.is_some() {
        ThemeSource::Detected
    } else {
        ThemeSource::Fallback
    };

    ResolvedTheme {
        theme: theme::resolve(explicit, detected, color_mode),
        explicit,
        detected,
        source,
    }
}

/// Runs one probe with a hard timeout. Any failure counts as "no answer".
///
/// The 120ms bound guards only [`PlatformProbe`]. An injected probe runs
/// inline in [`resolve_startup`] because it is a test fixture whose timing
/// the caller controls.
async fn probe_background(probe: Arc<dyn BackgroundProbe>) -> Option<(u8, u8, u8)> {
    let handle = tokio::task::spawn_blocking(move || probe.background());
    match tokio::time::timeout(PROBE_TIMEOUT, handle).await {
        Ok(joined) => joined.ok().flatten(),
        Err(_) => None,
    }
}

/// Parses `RSIA_THEME`; `auto` and unrecognised values mean "no preference".
fn parse_env_theme(raw: &str) -> Option<ThemeMode> {
    if raw.trim().eq_ignore_ascii_case("auto") {
        return None;
    }
    let mode = parse_theme_value(raw);
    if mode.is_none() {
        tracing::warn!(value = raw, "ignoring an unrecognised RSIA_THEME value");
    }
    mode
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;
    use crate::theme::{ColorMode, ThemeMode, ThemeSource};

    struct Probe {
        calls: AtomicUsize,
        result: Option<(u8, u8, u8)>,
        delay: Duration,
    }

    impl Probe {
        fn new(result: Option<(u8, u8, u8)>) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                result,
                delay: Duration::ZERO,
            }
        }
        fn slow(result: Option<(u8, u8, u8)>, delay: Duration) -> Self {
            Self {
                delay,
                ..Self::new(result)
            }
        }
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl BackgroundProbe for Probe {
        fn background(&self) -> Option<(u8, u8, u8)> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(self.delay);
            self.result
        }
    }

    struct GatedProbe {
        open: std::sync::Mutex<bool>,
        changed: std::sync::Condvar,
        entered: AtomicUsize,
        exited: AtomicUsize,
    }

    impl GatedProbe {
        fn new() -> Self {
            Self {
                open: std::sync::Mutex::new(false),
                changed: std::sync::Condvar::new(),
                entered: AtomicUsize::new(0),
                exited: AtomicUsize::new(0),
            }
        }

        fn entered(&self) -> usize {
            self.entered.load(Ordering::SeqCst)
        }

        fn exited(&self) -> usize {
            self.exited.load(Ordering::SeqCst)
        }

        fn release(&self) {
            *self.open.lock().unwrap() = true;
            self.changed.notify_all();
        }
    }

    impl BackgroundProbe for GatedProbe {
        fn background(&self) -> Option<(u8, u8, u8)> {
            self.entered.fetch_add(1, Ordering::SeqCst);
            let mut open = self.open.lock().unwrap();
            while !*open {
                let (guard, _) = self
                    .changed
                    .wait_timeout(open, Duration::from_secs(10))
                    .unwrap();
                open = guard;
            }
            drop(open);
            self.exited.fetch_add(1, Ordering::SeqCst);
            Some((0, 0, 0))
        }
    }

    #[test]
    fn color_mode_follows_no_color_and_dumb_terminals() {
        let env = |no_color: Option<&str>, term: Option<&str>| Environment {
            no_color: no_color.map(str::to_owned),
            term: term.map(str::to_owned),
            ..Environment::default()
        };
        assert_eq!(color_mode(&env(None, None)), ColorMode::TrueColor);
        assert_eq!(
            color_mode(&env(Some(""), None)),
            ColorMode::TrueColor,
            "an empty NO_COLOR keeps color"
        );
        assert_eq!(color_mode(&env(Some("1"), None)), ColorMode::NoColor);
        assert_eq!(color_mode(&env(None, Some("dumb"))), ColorMode::NoColor);
    }

    #[test]
    fn colorfgbg_uses_the_last_field_and_ignores_unknown_values() {
        assert_eq!(parse_colorfgbg("0;15"), Some(ThemeMode::Light));
        assert_eq!(parse_colorfgbg("0;7"), Some(ThemeMode::Light));
        assert_eq!(parse_colorfgbg("15;0"), Some(ThemeMode::Dark));
        assert_eq!(parse_colorfgbg("0;8"), Some(ThemeMode::Dark));
        for raw in ["0;", "", "0;99", "0;x"] {
            assert_eq!(parse_colorfgbg(raw), None, "{raw:?}");
        }
    }

    #[test]
    fn rgb_lightness_splits_light_and_dark() {
        assert_eq!(mode_from_rgb((255, 255, 255)), ThemeMode::Light);
        assert_eq!(mode_from_rgb((0, 0, 0)), ThemeMode::Dark);
    }

    #[tokio::test]
    async fn startup_skips_probing_when_an_explicit_theme_exists() {
        let probe = Arc::new(Probe::new(Some((0, 0, 0))));
        let resolved = resolve_startup(
            &Environment::default(),
            Some(ThemeMode::Light),
            Some(probe.clone() as Arc<dyn BackgroundProbe>),
            false,
        )
        .await;
        assert_eq!(resolved.theme.mode, ThemeMode::Light);
        assert_eq!(probe.calls(), 0);
    }

    #[tokio::test]
    async fn startup_uses_colorfgbg_after_a_failed_probe() {
        let probe = Arc::new(Probe::new(None));
        let environment = Environment {
            colorfgbg: Some("0;15".to_owned()),
            ..Environment::default()
        };
        let resolved = resolve_startup(
            &environment,
            None,
            Some(probe as Arc<dyn BackgroundProbe>),
            false,
        )
        .await;
        assert_eq!(resolved.theme.mode, ThemeMode::Light);
        assert_eq!(resolved.source, ThemeSource::Detected);
    }

    #[tokio::test]
    async fn startup_fails_over_to_light_when_the_probe_fails() {
        let resolved = resolve_startup(
            &Environment::default(),
            None,
            Some(Arc::new(Probe::new(None)) as Arc<dyn BackgroundProbe>),
            false,
        )
        .await;
        assert_eq!(resolved.theme.mode, ThemeMode::Light);
        assert_eq!(resolved.source, ThemeSource::Fallback);
    }

    #[tokio::test]
    async fn probe_background_gives_up_after_the_native_timeout() {
        // Real clock on purpose: `start_paused` auto-advances the timeout and
        // would never exercise the 120ms bound.
        let probe = Arc::new(GatedProbe::new());
        let started = std::time::Instant::now();
        let handle = tokio::spawn(probe_background(probe.clone()));
        while probe.entered() == 0 {
            tokio::task::yield_now().await;
        }
        let result = handle.await.expect("the probe task");
        let elapsed = started.elapsed();
        assert!(result.is_none(), "a probe that never answers must time out");
        assert!(
            elapsed >= PROBE_TIMEOUT,
            "returned before the {PROBE_TIMEOUT:?} bound: {elapsed:?}"
        );
        probe.release();
        while probe.exited() == 0 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn an_injected_probe_answers_inline_without_the_timeout() {
        // A slow injected probe blocks until it answers: the timeout guards
        // only the real `PlatformProbe` (see `resolve_startup`).
        let probe = Arc::new(Probe::slow(Some((0, 0, 0)), Duration::from_millis(400)));
        let resolved = resolve_startup(
            &Environment::default(),
            None,
            Some(probe as Arc<dyn BackgroundProbe>),
            false,
        )
        .await;
        assert_eq!(resolved.theme.mode, ThemeMode::Dark);
        assert_eq!(resolved.source, ThemeSource::Detected);
    }

    #[tokio::test]
    async fn startup_reads_the_env_theme_and_skips_probing() {
        let probe = Arc::new(Probe::new(Some((0, 0, 0))));
        let environment = Environment {
            rsia_theme: Some("dark".to_owned()),
            ..Environment::default()
        };
        let resolved = resolve_startup(
            &environment,
            None,
            Some(probe.clone() as Arc<dyn BackgroundProbe>),
            false,
        )
        .await;
        assert_eq!(resolved.theme.mode, ThemeMode::Dark);
        assert_eq!(resolved.source, ThemeSource::Env);
        assert_eq!(probe.calls(), 0);
    }

    #[tokio::test]
    async fn startup_ignores_the_probe_under_no_color() {
        let probe = Arc::new(Probe::new(Some((0, 0, 0))));
        let environment = Environment {
            no_color: Some("1".to_owned()),
            ..Environment::default()
        };
        let resolved = resolve_startup(
            &environment,
            None,
            Some(probe.clone() as Arc<dyn BackgroundProbe>),
            false,
        )
        .await;
        assert_eq!(resolved.theme.color_mode, ColorMode::NoColor);
        assert_eq!(probe.calls(), 0);
    }
}
