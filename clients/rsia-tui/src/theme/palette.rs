//! The semantic colour table for the light, dark, and plain themes.
//!
//! Named ANSI tokens stay delegated to the terminal palette; the surfaces and
//! the selection use explicit RGB values so they read independently of the
//! terminal background (spec 60.22 §3.2). `PLAIN` is the `NoColor` table: every
//! token is `Color::Reset`, and its `mode` is only a nominal `Light`.

use ratatui::style::Color;

use super::{ColorMode, Theme, ThemeMode};

/// The light theme: dark ink on a light paper surface.
pub(super) const LIGHT: Theme = Theme {
    mode: ThemeMode::Light,
    color_mode: ColorMode::TrueColor,
    muted: Color::DarkGray,
    accent: Color::Cyan,
    success: Color::Green,
    warning: Color::Yellow,
    error: Color::Red,
    surface_bg: Color::Rgb(0xE8, 0xE8, 0xE8),
    surface_fg: Color::Rgb(0x1B, 0x1B, 0x1F),
    overlay_bg: Color::Rgb(0xF2, 0xF8, 0xFE),
    overlay_fg: Color::Rgb(0x1B, 0x1B, 0x1F),
    selection_bg: Color::Rgb(0x2A, 0x4F, 0x9E),
    selection_fg: Color::Rgb(0xE8, 0xE8, 0xE8),
};

/// The dark theme: light ink on a near-black paper surface.
pub(super) const DARK: Theme = Theme {
    mode: ThemeMode::Dark,
    color_mode: ColorMode::TrueColor,
    muted: Color::Gray,
    accent: Color::Cyan,
    success: Color::Green,
    warning: Color::Yellow,
    error: Color::Red,
    surface_bg: Color::Rgb(0x1E, 0x1F, 0x24),
    surface_fg: Color::Rgb(0xE8, 0xE8, 0xEA),
    overlay_bg: Color::Rgb(0x17, 0x18, 0x1C),
    overlay_fg: Color::Rgb(0xE8, 0xE8, 0xEA),
    selection_bg: Color::Rgb(0x2A, 0x4F, 0x9E),
    selection_fg: Color::Rgb(0xE8, 0xE8, 0xEA),
};

/// The `NoColor` table: every token is reset and only `REVERSED` selection survives.
pub(super) const PLAIN: Theme = Theme {
    mode: ThemeMode::Light,
    color_mode: ColorMode::NoColor,
    muted: Color::Reset,
    accent: Color::Reset,
    success: Color::Reset,
    warning: Color::Reset,
    error: Color::Reset,
    surface_bg: Color::Reset,
    surface_fg: Color::Reset,
    overlay_bg: Color::Reset,
    overlay_fg: Color::Reset,
    selection_bg: Color::Reset,
    selection_fg: Color::Reset,
};

impl Theme {
    /// The light table.
    #[must_use]
    pub const fn light() -> Self {
        LIGHT
    }

    /// The dark table.
    #[must_use]
    pub const fn dark() -> Self {
        DARK
    }

    /// The `NoColor` table.
    #[must_use]
    pub const fn plain() -> Self {
        PLAIN
    }
}

/// The WCAG 2.x relative-luminance ratio between two RGB colours.
///
/// The ratio is symmetric and ranges from 1:1 to 21:1. It backs the palette
/// self-check in the tests; rendering never calls it (spec 60.22 §3.3).
#[must_use]
pub fn contrast(fg: (u8, u8, u8), bg: (u8, u8, u8)) -> f32 {
    fn channel(value: u8) -> f32 {
        let value = f32::from(value) / 255.0;
        if value <= 0.039_28 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    }

    let luminance =
        |(r, g, b): (u8, u8, u8)| 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
    let (first, second) = (luminance(fg), luminance(bg));
    let (lighter, darker) = if first >= second {
        (first, second)
    } else {
        (second, first)
    };
    (lighter + 0.05) / (darker + 0.05)
}

#[cfg(test)]
mod tests {
    use ratatui::style::Color;

    use super::{ColorMode, Theme, contrast};

    #[test]
    fn light_and_dark_tokens_match_the_table() {
        let light = Theme::light();
        assert_eq!(light.muted, Color::DarkGray);
        assert_eq!(light.accent, Color::Cyan);
        assert_eq!(light.success, Color::Green);
        assert_eq!(light.warning, Color::Yellow);
        assert_eq!(light.error, Color::Red);
        assert_eq!(light.surface_bg, Color::Rgb(0xE8, 0xE8, 0xE8));
        assert_eq!(light.surface_fg, Color::Rgb(0x1B, 0x1B, 0x1F));
        assert_eq!(light.overlay_bg, Color::Rgb(0xF2, 0xF8, 0xFE));
        assert_eq!(light.selection_bg, Color::Rgb(0x2A, 0x4F, 0x9E));
        assert_eq!(light.selection_fg, Color::Rgb(0xE8, 0xE8, 0xE8));
        let dark = Theme::dark();
        assert_eq!(dark.muted, Color::Gray);
        assert_eq!(dark.accent, Color::Cyan);
        assert_eq!(dark.success, Color::Green);
        assert_eq!(dark.warning, Color::Yellow);
        assert_eq!(dark.error, Color::Red);
        assert_eq!(dark.surface_bg, Color::Rgb(0x1E, 0x1F, 0x24));
        assert_eq!(dark.surface_fg, Color::Rgb(0xE8, 0xE8, 0xEA));
        assert_eq!(dark.overlay_bg, Color::Rgb(0x17, 0x18, 0x1C));
        assert_eq!(dark.overlay_fg, Color::Rgb(0xE8, 0xE8, 0xEA));
    }

    #[test]
    fn plain_resets_every_token() {
        let plain = Theme::plain();
        assert_eq!(plain.color_mode, ColorMode::NoColor);
        for token in [
            plain.muted,
            plain.accent,
            plain.success,
            plain.warning,
            plain.error,
            plain.surface_bg,
            plain.surface_fg,
            plain.overlay_bg,
            plain.overlay_fg,
            plain.selection_bg,
            plain.selection_fg,
        ] {
            assert_eq!(token, Color::Reset);
        }
    }

    #[test]
    fn explicit_pairs_meet_the_wcag_floor() {
        assert!(contrast((0x1B, 0x1B, 0x1F), (0xE8, 0xE8, 0xE8)) >= 7.0);
        assert!(contrast((0x1B, 0x1B, 0x1F), (0xF2, 0xF8, 0xFE)) >= 7.0);
        assert!(contrast((0xE8, 0xE8, 0xEA), (0x1E, 0x1F, 0x24)) >= 7.0);
        assert!(contrast((0xE8, 0xE8, 0xEA), (0x17, 0x18, 0x1C)) >= 7.0);
        assert!(contrast((0xE8, 0xE8, 0xE8), (0x2A, 0x4F, 0x9E)) >= 4.5);
        assert!(contrast((0xE8, 0xE8, 0xEA), (0x2A, 0x4F, 0x9E)) >= 4.5);
    }
}
