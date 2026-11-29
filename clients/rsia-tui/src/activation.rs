//! The activation guard (spec 60.15 §3.5).
//!
//! A key that leaves a layer must not repeat into the next one. The guard
//! swallows the resolved chord until the terminal reports its release, or, on a
//! terminal that reports no releases, for one second after the last event.

use std::time::Duration;

use crossterm::event::KeyEventKind;
use rsia_keymap::KeyChord;
use tokio::time::Instant;

/// How long an unreleased activation chord stays swallowed.
pub const ACTIVATION_WINDOW: Duration = Duration::from_secs(1);

/// Swallows repeats of the chord that just left the focused layer.
pub struct ActivationGuard {
    chord: KeyChord,
    block_until: Instant,
    window: Duration,
    releases_reported: bool,
    active: bool,
}

impl ActivationGuard {
    /// Arms a guard for `chord` at `now`, for the generic one-second window.
    #[must_use]
    pub fn arm(chord: KeyChord, now: Instant, releases_reported: bool) -> Self {
        Self::arm_for(chord, now, releases_reported, ACTIVATION_WINDOW)
    }

    /// Arms a guard for `chord` at `now` for a caller-specific window.
    ///
    /// The approval modal arms the shorter window that belongs to its own
    /// close guard; every other layer keeps [`ACTIVATION_WINDOW`].
    #[must_use]
    pub fn arm_for(
        chord: KeyChord,
        now: Instant,
        releases_reported: bool,
        window: Duration,
    ) -> Self {
        Self {
            chord,
            block_until: now + window,
            window,
            releases_reported,
            active: true,
        }
    }

    /// Returns true when the event is consumed by the guard.
    pub fn consume(&mut self, chord: KeyChord, kind: KeyEventKind, now: Instant) -> bool {
        if !self.active {
            return false;
        }
        if chord != self.chord {
            // A different release belongs to another key and says nothing about
            // this one; a different press is the user's next real keystroke.
            if kind == KeyEventKind::Release {
                return false;
            }
            self.active = false;
            return false;
        }
        match kind {
            KeyEventKind::Release => {
                if !self.releases_reported {
                    return false;
                }
                self.active = false;
                true
            }
            KeyEventKind::Repeat => {
                self.block_until = now + self.window;
                true
            }
            KeyEventKind::Press if self.releases_reported => {
                // A release would have ended the guard already; this is a new
                // press after one.
                self.active = false;
                false
            }
            KeyEventKind::Press if now < self.block_until => {
                self.block_until = now + self.window;
                true
            }
            KeyEventKind::Press => {
                self.active = false;
                false
            }
        }
    }

    /// Whether the guard still swallows events.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyEventKind::{Press, Release, Repeat};
    use rsia_keymap::{KeyChord, KeyName};
    use std::time::Duration;

    fn a() -> KeyChord {
        KeyChord::plain(KeyName::Char('a'))
    }

    #[test]
    fn an_enhanced_terminal_ends_the_guard_on_release() {
        let start = Instant::now();
        let mut guard = ActivationGuard::arm(a(), start, true);
        assert!(guard.consume(a(), Repeat, start + Duration::from_millis(10)));
        assert!(guard.consume(a(), Release, start + Duration::from_millis(20)));
        assert!(!guard.is_active());
        assert!(!guard.consume(a(), Press, start + Duration::from_millis(30)));
    }

    #[test]
    fn an_old_terminal_swallows_presses_inside_one_second() {
        let start = Instant::now();
        let mut guard = ActivationGuard::arm(a(), start, false);
        assert!(guard.consume(a(), Press, start + Duration::from_millis(999)));
        assert!(guard.is_active(), "the window is refreshed");
        // The press above moved the boundary to start + 1.999s; the window has
        // not ended merely because one second passed since the arm.
        assert!(!guard.consume(a(), Press, start + Duration::from_millis(1_999)));
        assert!(!guard.is_active());
    }

    #[test]
    fn a_repeat_refreshes_the_window() {
        let start = Instant::now();
        let mut guard = ActivationGuard::arm(a(), start, false);
        assert!(guard.consume(a(), Repeat, start + Duration::from_millis(900)));
        assert!(guard.consume(a(), Press, start + Duration::from_millis(1_500)));
    }

    #[test]
    fn another_chord_disarms_on_press_and_survives_on_release() {
        let start = Instant::now();
        let b = KeyChord::plain(KeyName::Char('b'));
        let mut guard = ActivationGuard::arm(a(), start, true);
        assert!(!guard.consume(b, Release, start + Duration::from_millis(1)));
        assert!(guard.is_active());
        assert!(!guard.consume(b, Press, start + Duration::from_millis(2)));
        assert!(!guard.is_active());
    }

    #[test]
    fn an_inactive_guard_consumes_nothing() {
        let start = Instant::now();
        let mut guard = ActivationGuard::arm(a(), start, true);
        guard.consume(a(), Release, start);
        assert!(!guard.consume(a(), Repeat, start));
    }

    #[test]
    fn a_custom_window_refreshes_itself_not_the_generic_one() {
        let start = Instant::now();
        let window = Duration::from_millis(300);
        let mut guard = ActivationGuard::arm_for(a(), start, false, window);
        assert!(guard.consume(a(), Press, start + Duration::from_millis(299)));
        // The swallowed press refreshed the 300 ms window, not the 1 s one.
        assert!(!guard.consume(a(), Press, start + Duration::from_millis(599)));
    }
}
