//! The redraw gate, the animation phase, and status-only frames (spec 60.0 §8).
//!
//! The event loop never draws per event. It marks the state dirty and asks the
//! gate for the next deadline: a delta-triggered draw waits at most
//! [`FRAME_GATE`] after the previous one, a busy session polls its status at
//! [`IDLE_DEADLINE`], and an animated status advances every
//! [`ANIMATION_DEADLINE`]. A reconnect that outlives
//! [`SLOW_RECONNECT_AFTER`] stops being animated and renders only the status
//! rows every [`SLOW_RECONNECT_FRAME`] (spec 60.0 AC-33).
//!
//! [`render_status_only`] is that slow path's renderer: it draws the status,
//! composer status, and hints rows into an existing buffer and touches no other
//! cell, so a long transcript is never re-laid-out just to change a note.

use std::time::Duration;

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::widgets::{Clear, Paragraph, Widget};
use tokio::time::Instant;

use crate::state::TuiState;
use crate::{hint_line, layout, status_lines, theme};

/// The shortest gap between two delta-triggered draws.
pub const FRAME_GATE: Duration = Duration::from_millis(16);

/// The animation phase length: one spinner step every 80ms.
pub const ANIMATION_DEADLINE: Duration = Duration::from_millis(80);

/// How often a busy session without deltas refreshes its status.
pub const IDLE_DEADLINE: Duration = Duration::from_millis(50);

/// A reconnect older than this is slow: no animation, status frames only.
pub const SLOW_RECONNECT_AFTER: Duration = Duration::from_secs(30);

/// The slow-reconnect status-only frame interval.
pub const SLOW_RECONNECT_FRAME: Duration = Duration::from_secs(5);

/// The number of spinner phases before the animation repeats.
const SPINNER_PHASES: u128 = 10;

/// One reconnect's clock: the instant the connection first reported
/// `Reconnecting`, kept across `Connecting` retries (spec 140 §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectEpisode {
    started: Instant,
}

impl ReconnectEpisode {
    /// Starts an episode at `started`.
    #[must_use]
    pub fn started_at(started: Instant) -> Self {
        Self { started }
    }

    /// How long this reconnect has lasted at `now`.
    #[must_use]
    pub fn age(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.started)
    }

    /// The instant the reconnect turns slow.
    #[must_use]
    pub fn crossing(&self) -> Instant {
        self.started + SLOW_RECONNECT_AFTER
    }

    /// Whether this reconnect has outlived [`SLOW_RECONNECT_AFTER`].
    #[must_use]
    pub fn is_slow(&self, now: Instant) -> bool {
        self.age(now) >= SLOW_RECONNECT_AFTER
    }
}

/// The gate's memory: the last frame it drew and the last slow heartbeat.
///
/// Dirtiness is not stored here. The event loop owns the dirty flag because it
/// is the side that drains the queue, and every decision is passed the flag
/// explicitly so clearing it at the start of a tick can never lose a delta.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RedrawState {
    pub last_draw: Option<Instant>,
    /// When the last slow-reconnect status-only frame was drawn. `None` until
    /// the first heartbeat of the current episode.
    pub last_slow_frame: Option<Instant>,
}

impl RedrawState {
    /// Whether `dirty` work may draw at `now`.
    #[must_use]
    pub fn should_draw(&self, now: Instant, dirty: bool) -> bool {
        dirty
            && self
                .last_draw
                .is_none_or(|last_draw| now >= last_draw + FRAME_GATE)
    }

    /// Records that a frame was drawn at `now`.
    pub fn drawn(&mut self, now: Instant) {
        self.last_draw = Some(now);
    }

    /// The next instant at which the loop must act, or [`None`] when idle.
    ///
    /// `reconnect` is the current episode. Before [`SLOW_RECONNECT_AFTER`] the
    /// crossing itself is one of the deadlines, so the loop wakes there even
    /// when nothing is dirty, busy, or animated. At or beyond the threshold the
    /// reconnect owns the schedule: one status-only frame every
    /// [`SLOW_RECONNECT_FRAME`], with animation and idle polling suppressed.
    /// A `dirty` frame keeps its own [`FRAME_GATE`] deadline in every state, so
    /// a slow reconnect never delays an approval or a queue notice.
    #[must_use]
    pub fn deadline(
        &self,
        now: Instant,
        dirty: bool,
        busy: bool,
        animated: bool,
        reconnect: Option<&ReconnectEpisode>,
    ) -> Option<Instant> {
        // A dirty frame owns the next wake: it draws at the gate even during a
        // slow reconnect, never later and never as a status-only frame.
        if dirty {
            return Some(
                self.last_draw
                    .map_or(now, |last_draw| last_draw + FRAME_GATE),
            );
        }
        // Past 30s the reconnect owns the schedule: one status frame every 5s.
        if let Some(episode) = reconnect
            && episode.is_slow(now)
        {
            return Some(self.next_slow_frame(now, episode));
        }
        // Before the crossing, the crossing itself is a waitable deadline.
        let mut deadline = reconnect.map(ReconnectEpisode::crossing);
        if busy {
            let idle = now + IDLE_DEADLINE;
            deadline = Some(deadline.map_or(idle, |current| current.min(idle)));
        }
        if animated {
            let animation = now + ANIMATION_DEADLINE;
            deadline = Some(deadline.map_or(animation, |current| current.min(animation)));
        }
        deadline
    }

    /// The next heartbeat instant, clamped to `now` when it is past due.
    fn next_slow_frame(&self, now: Instant, episode: &ReconnectEpisode) -> Instant {
        self.last_slow_frame
            .map_or(episode.crossing(), |last| last + SLOW_RECONNECT_FRAME)
            .max(now)
    }

    /// Whether the slow-reconnect heartbeat is due at `now`.
    #[must_use]
    pub fn slow_frame_due(&self, now: Instant, episode: &ReconnectEpisode) -> bool {
        episode.is_slow(now) && now >= self.next_slow_frame(now, episode)
    }

    /// Records that a `StatusOnly` heartbeat was drawn at `now`.
    ///
    /// A `Full` frame must never call this: it does not advance the grid, so
    /// frequent status updates cannot postpone or drift the heartbeat.
    pub fn mark_slow_frame(&mut self, now: Instant) {
        self.last_slow_frame = Some(now);
    }

    /// Forgets the heartbeat phase when its episode ends or restarts.
    ///
    /// Called by the status path on `Attached`/`Failed`/`Closed`, by `rebind`,
    /// and by the restart path.
    pub fn clear_slow_frame(&mut self) {
        self.last_slow_frame = None;
    }
}

/// The spinner phase for `now`, in `0..10`, advancing every
/// [`ANIMATION_DEADLINE`] from `epoch`.
#[must_use]
pub fn spinner_frame(now: Instant, epoch: Instant) -> usize {
    let elapsed = now.saturating_duration_since(epoch).as_millis();
    let phase = elapsed / ANIMATION_DEADLINE.as_millis() % SPINNER_PHASES;
    usize::try_from(phase).unwrap_or(0)
}

/// Re-renders only the status, composer status, and hints rows into `buffer`.
///
/// Every other cell keeps whatever the previous full frame left there. This is
/// the slow-reconnect path, so the transcript, todo regions, editor, and top
/// bar are never redrawn (spec 60.0 AC-33). A composer status row that an
/// overlay covers keeps the overlay's cells: the overlay owns the content rows
/// above the status line, and patching under it would erase a row out of the
/// overlay until the next full frame (spec 60.18 §3.5).
pub fn render_status_only(state: &TuiState, buffer: &mut Buffer, width: u16, height: u16) {
    // A status-only frame draws no transcript, so the previous snapshot no
    // longer describes the screen; hit-tests must see "no snapshot" instead.
    // The transcript snapshot is dropped because this frame did not redraw it.
    // The completion rect is deliberately kept: the overlay rows are still on
    // screen, so keys and mouse must agree that it still owns its cells.
    crate::view::geometry::invalidate();
    let plan = layout::plan(Rect::new(0, 0, width, height), state);
    if plan.too_small {
        return;
    }
    // A partial frame renders into a buffer that still holds the previous
    // frame, and `Paragraph` writes only its own cells. Clearing both rects
    // first is what removes the tail of a longer previous note.
    Clear.render(plan.status, buffer);
    Paragraph::new(status_lines(state, width))
        .style(theme::hint_style())
        .render(plan.status, buffer);
    // The plan still names the composer status row while every overlay covers
    // it; patching would erase the session-picker row above its pinned
    // load-more marker. The status and hint rows sit below every overlay and
    // stay patchable.
    let overlay_open = state.modal_open() || state.effort_picker.open;
    if !overlay_open && let Some(rect) = plan.composer_status {
        Clear.render(rect, buffer);
        crate::draw_composer_status(state, rect, buffer);
    }
    if let Some(rect) = plan.hints {
        Clear.render(rect, buffer);
        Paragraph::new(hint_line(&state.keybindings, width))
            .style(theme::hint_style())
            .render(rect, buffer);
    }
}
