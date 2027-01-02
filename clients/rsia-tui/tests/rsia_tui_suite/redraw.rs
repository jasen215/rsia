#![allow(dead_code, unused_imports)]
//! The redraw gate, the spinner phase, and status-only frames (spec 60.0 §8).
//!
//! The gate batches every delta that lands inside one frame window into a
//! single draw. Status-only frames exist for the slow-reconnect path: the
//! transcript is already drawn, so re-rendering it would be wasted work.

use crate::support;

use std::time::Duration;

use tokio::time::Instant;

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use rsia_tui::layout::plan;
use rsia_tui::{
    FRAME_GATE, ReconnectEpisode, RedrawState, SLOW_RECONNECT_AFTER, TuiView, render_buffer,
    render_status_only, spinner_frame,
};
use support::{notice, view, view_with_nodes};

/// Applies one transport delta to the view, the way the projection would.
fn apply_delta(state: &mut TuiView) {
    state.page.last_seq += 1;
    state.show_note(
        rsia_tui::NoteKind::Info,
        format!("delta {}", state.page.last_seq),
    );
}

/// A view whose transcript is one informational notice.
fn view_with_notice(text: &str) -> TuiView {
    view_with_nodes(vec![notice(text)])
}

/// The same view as [`view_with_notice`] with a different directory label.
fn state_with_directory(directory: &str) -> TuiView {
    let mut state = view_with_notice("hello");
    state.directory = directory.to_string();
    state
}

/// Whether every cell that changed between `before` and `after` lives inside
/// the status rect or the hints row of `state`.
///
/// At least one cell must have changed, so a status renderer that draws nothing
/// cannot pass. The plan is computed from the state that was rendered, which is
/// what `render_status_only` itself uses.
fn diff_is_inside_status_rows(
    before: &Buffer,
    after: &Buffer,
    state: &TuiView,
    width: u16,
    height: u16,
) -> bool {
    let plan = plan(Rect::new(0, 0, width, height), state);
    let status = plan.status;
    let composer = plan.composer_status;
    let hints = plan.hints;
    let mut changed = 0_usize;
    for y in 0..height {
        for x in 0..width {
            if before[(x, y)] == after[(x, y)] {
                continue;
            }
            changed += 1;
            let in_status = status.contains((x, y).into());
            let in_composer = composer.is_some_and(|rect| rect.contains((x, y).into()));
            let in_hints = hints.is_some_and(|rect| rect.contains((x, y).into()));
            if !in_status && !in_composer && !in_hints {
                return false;
            }
        }
    }
    changed > 0
}

fn gate_at(last_draw: Instant) -> RedrawState {
    RedrawState {
        last_draw: Some(last_draw),
        last_slow_frame: None,
    }
}

#[test]
fn one_hundred_deltas_in_one_16ms_window_draw_once() {
    let epoch = Instant::now();
    let mut gate = RedrawState::default();
    let mut state = view();
    gate.drawn(epoch);

    // 100 deltas spread across (0, 16ms): none may draw inside the window.
    let mut draws = 0;
    for index in 0..100_u32 {
        apply_delta(&mut state);
        let now = epoch + Duration::from_micros(u64::from(index) * 160);
        assert!(now < epoch + FRAME_GATE);
        if gate.should_draw(now, true) {
            draws += 1;
            gate.drawn(now);
        }
    }
    assert_eq!(draws, 0);

    // The first tick at the gate draws once; the next one is held back.
    let at_gate = epoch + FRAME_GATE;
    assert!(gate.should_draw(at_gate, true));
    draws += 1;
    gate.drawn(at_gate);
    assert_eq!(draws, 1);
    assert!(!gate.should_draw(at_gate + Duration::from_millis(1), true));
}

#[test]
fn a_fresh_gate_draws_immediately_then_waits_for_the_gate() {
    let epoch = Instant::now();
    let mut gate = RedrawState::default();
    assert!(gate.should_draw(epoch, true));
    gate.drawn(epoch + Duration::from_millis(16));
    assert!(!gate.should_draw(epoch + Duration::from_millis(17), true));
}

#[test]
fn a_slow_reconnect_schedules_five_second_frames() {
    let now = Instant::now();
    let episode = ReconnectEpisode::started_at(now - Duration::from_secs(31));
    let mut gate = RedrawState::default();
    gate.mark_slow_frame(now);
    assert_eq!(
        gate.deadline(now, false, false, false, Some(&episode)),
        Some(now + Duration::from_secs(5))
    );
}

#[test]
fn the_slow_reconnect_boundary_is_exactly_thirty_seconds() {
    let now = Instant::now();
    let episode = ReconnectEpisode::started_at(now - Duration::from_secs(30));
    assert_eq!(
        RedrawState::default().deadline(now, false, false, false, Some(&episode)),
        Some(now)
    );
}

#[test]
fn deadline_before_thirty_arms_the_crossing() {
    let now = Instant::now();
    let episode = ReconnectEpisode::started_at(now - Duration::from_secs(29));
    assert_eq!(
        RedrawState::default().deadline(now, false, false, false, Some(&episode)),
        Some(now + Duration::from_secs(1))
    );
}

#[test]
fn dirty_wins_over_the_heartbeat() {
    let now = Instant::now();
    let episode = ReconnectEpisode::started_at(now - Duration::from_secs(31));
    let last_draw = now - Duration::from_millis(4);
    let mut gate = gate_at(last_draw);
    assert_eq!(
        gate.deadline(now, true, false, false, Some(&episode)),
        Some(last_draw + FRAME_GATE),
        "a dirty frame waits for its gate, not for the heartbeat"
    );
    gate.drawn(last_draw + FRAME_GATE);
    assert_eq!(
        gate.last_slow_frame, None,
        "a full frame moves no heartbeat phase"
    );
    assert!(gate.slow_frame_due(last_draw + FRAME_GATE, &episode));
}

#[test]
fn slow_frame_is_scheduled_once_per_five_seconds() {
    let now = Instant::now();
    let episode = ReconnectEpisode::started_at(now - Duration::from_secs(31));
    let mut gate = RedrawState::default();
    gate.mark_slow_frame(now);
    for animated in [false, true] {
        assert_eq!(
            gate.deadline(now, false, true, animated, Some(&episode)),
            Some(now + Duration::from_secs(5)),
            "slow reconnect suppresses idle and animation deadlines"
        );
    }
    assert!(!gate.slow_frame_due(now + Duration::from_secs(4), &episode));
    assert!(gate.slow_frame_due(now + Duration::from_secs(5), &episode));
}

#[test]
fn a_late_heartbeat_reschedules_from_now() {
    let now = Instant::now();
    let episode = ReconnectEpisode::started_at(now - Duration::from_secs(46));
    let mut gate = RedrawState::default();
    gate.mark_slow_frame(now - Duration::from_secs(12));
    assert!(gate.slow_frame_due(now, &episode));
    assert_eq!(
        gate.deadline(now, false, false, false, Some(&episode)),
        Some(now),
        "a past-due heartbeat acts now, it does not burst"
    );
    gate.mark_slow_frame(now);
    assert_eq!(
        gate.deadline(now, false, false, false, Some(&episode)),
        Some(now + Duration::from_secs(5))
    );
}

#[test]
fn clear_slow_frame_restarts_the_phase() {
    let now = Instant::now();
    let episode = ReconnectEpisode::started_at(now);
    let mut gate = RedrawState::default();
    gate.mark_slow_frame(now);
    gate.clear_slow_frame();
    assert!(!gate.slow_frame_due(now, &episode));
    assert_eq!(
        gate.deadline(now, false, false, false, Some(&episode)),
        Some(now + SLOW_RECONNECT_AFTER)
    );
}

#[test]
fn a_status_only_frame_leaves_transcript_cells_untouched() {
    let stamp = Style::default().fg(Color::Red);
    let mut buffer = render_buffer(&view_with_notice("hello"), 80, 24);
    let plan = plan(Rect::new(0, 0, 80, 24), &view_with_notice("hello"));
    let sentinels = [
        (0, plan.top_bar.y),
        (0, plan.transcript.y),
        (0, plan.editor.y),
    ];
    for (x, y) in sentinels {
        buffer[(x, y)].set_symbol("X").set_style(stamp);
    }
    let sentinel_styles: Vec<_> = sentinels
        .iter()
        .map(|&(x, y)| buffer[(x, y)].style())
        .collect();
    let before = buffer.clone();
    let state = state_with_directory("changed");
    render_status_only(&state, &mut buffer, 80, 24);

    for (index, (x, y)) in sentinels.into_iter().enumerate() {
        assert_eq!(
            buffer[(x, y)].symbol(),
            "X",
            "cell ({x}, {y}) was repainted"
        );
        assert_eq!(
            buffer[(x, y)].style(),
            sentinel_styles[index],
            "cell ({x}, {y}) lost its style"
        );
    }
    assert!(diff_is_inside_status_rows(&before, &buffer, &state, 80, 24));
}

#[test]
fn a_shorter_status_identity_clears_the_old_tail() {
    let mut buffer = render_buffer(&state_with_directory("a-long-directory-name"), 80, 24);
    let before = buffer.clone();
    let state = state_with_directory("ok");
    render_status_only(&state, &mut buffer, 80, 24);

    let plan = plan(Rect::new(0, 0, 80, 24), &state);
    let row = plan.status.y + plan.status.height - 1;
    let new_text: String = (0..80_u16).map(|x| buffer[(x, row)].symbol()).collect();
    let old_text: String = (0..80_u16).map(|x| before[(x, row)].symbol()).collect();
    let new_len = new_text.trim_end().len();
    let old_len = old_text.trim_end().len();
    assert!(old_len > new_len);

    let mut old_tail_changed = 0_usize;
    for x in 0..80_u16 {
        let symbol = buffer[(x, row)].symbol();
        if usize::from(x) >= new_len {
            assert_eq!(symbol, " ", "stale glyph at ({x}, {row})");
        }
        if usize::from(x) >= new_len
            && usize::from(x) < old_len
            && before[(x, row)] != buffer[(x, row)]
        {
            old_tail_changed += 1;
        }
    }
    assert!(old_tail_changed > 0, "the old note tail never changed");
}

#[test]
fn the_spinner_phase_advances_every_80ms_and_wraps_at_10() {
    let epoch = Instant::now();
    assert_eq!(spinner_frame(epoch, epoch), 0);
    assert_eq!(spinner_frame(epoch + Duration::from_millis(80), epoch), 1);
    assert_eq!(spinner_frame(epoch + Duration::from_millis(800), epoch), 0);
}

#[test]
fn an_idle_gate_has_no_deadline() {
    let now = Instant::now();
    let gate = gate_at(now);
    assert_eq!(gate.deadline(now, false, false, false, None), None);
}

#[test]
fn busy_work_schedules_the_idle_deadline() {
    let now = Instant::now();
    let gate = gate_at(now - Duration::from_secs(1));
    assert_eq!(
        gate.deadline(now, false, true, false, None),
        Some(now + Duration::from_millis(50))
    );
}

#[test]
fn busy_and_dirty_take_the_earlier_gate() {
    let now = Instant::now();
    let gate = gate_at(now);
    assert_eq!(
        gate.deadline(now, true, true, false, None),
        Some(now + FRAME_GATE)
    );
}

#[test]
fn busy_and_dirty_take_the_gate_when_it_has_already_passed() {
    let now = Instant::now();
    let last_draw = now - Duration::from_secs(1);
    let gate = gate_at(last_draw);
    assert_eq!(
        gate.deadline(now, true, true, false, None),
        Some(last_draw + FRAME_GATE)
    );
}

#[test]
fn animation_schedules_the_next_phase() {
    let now = Instant::now();
    let gate = gate_at(now);
    assert_eq!(
        gate.deadline(now, false, false, true, None),
        Some(now + Duration::from_millis(80))
    );
}

#[test]
fn a_dirty_gate_without_a_previous_draw_is_due_now() {
    let now = Instant::now();
    let gate = RedrawState::default();
    assert_eq!(gate.deadline(now, true, false, false, None), Some(now));
}
