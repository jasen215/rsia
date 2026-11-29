//! The completion overlay's selection and window math (spec 61.5 §3.4).
//!
//! Every entry point clamps at read time, so a list that shrank between frames
//! can never index out of bounds. Rendering and input share these functions;
//! none of them touch the command table.

use crate::state::CompletionState;

/// The most rows the overlay shows; a display limit, not a match limit.
pub(super) const COMPLETION_ROWS: usize = 8;

/// The highlighted match, clamped to the current list.
pub(super) fn clamped_selection(state: &CompletionState, len: usize) -> usize {
    if len == 0 {
        0
    } else {
        state.selected.min(len - 1)
    }
}

/// The greatest legal `window_start` for a list of `len` rows.
fn max_start(len: usize, height: usize) -> usize {
    len.saturating_sub(height)
}

/// The read-time-clamped first visible row.
pub(super) fn window_start(state: &CompletionState, len: usize, height: usize) -> usize {
    state.window_start.min(max_start(len, height))
}

/// Scrolls the window so the clamped selection stays inside it.
fn ensure_visible(state: &mut CompletionState, len: usize, height: usize) {
    state.window_start = crate::view::panel::ensure_visible(
        state.window_start,
        clamped_selection(state, len),
        len,
        height,
    );
}

/// Moves the selection by `delta` rows, stopping at both ends.
///
/// Returns whether the clamped selection changed. The window is repaired even
/// when it did not, so a stale `window_start` never survives a key.
pub(crate) fn move_selection(
    state: &mut CompletionState,
    len: usize,
    height: usize,
    delta: isize,
) -> bool {
    if len == 0 {
        state.selected = 0;
        ensure_visible(state, len, height);
        return false;
    }
    let old = clamped_selection(state, len);
    let new = if delta >= 0 {
        old.saturating_add(delta.unsigned_abs()).min(len - 1)
    } else {
        old.saturating_sub(delta.unsigned_abs())
    };
    state.selected = new;
    ensure_visible(state, len, height);
    old != new
}

/// Moves the window by one whole page, keeping the selection's row (spec 61.5 §3.4).
///
/// Returns whether the selection or the window changed. Both edges stop; a
/// list that fits one window never moves.
pub(crate) fn page(state: &mut CompletionState, len: usize, height: usize, down: bool) -> bool {
    if height == 0 || len <= height {
        ensure_visible(state, len, height);
        return false;
    }
    let old_selected = clamped_selection(state, len);
    let old_start = window_start(state, len, height);
    let (start, new_selected) = if down {
        let start = old_start.saturating_add(height).min(max_start(len, height));
        (
            start,
            start
                .saturating_add(old_selected.saturating_sub(old_start))
                .min(len - 1),
        )
    } else {
        let start = old_start.saturating_sub(height);
        (
            start,
            start.saturating_add(old_selected.saturating_sub(old_start)),
        )
    };
    state.window_start = start;
    state.selected = new_selected;
    ensure_visible(state, len, height);
    old_selected != state.selected || old_start != state.window_start
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn up_and_down_stop_at_the_ends() {
        let mut state = CompletionState::default();
        assert!(!move_selection(&mut state, 2, 8, -1));
        assert_eq!(state.selected, 0);
        assert!(move_selection(&mut state, 2, 8, 1));
        assert!(!move_selection(&mut state, 2, 8, 1));
        assert_eq!(state.selected, 1);
        assert!(!move_selection(&mut CompletionState::default(), 1, 8, 1));
    }

    #[test]
    fn down_scrolls_the_window_by_one_at_the_bottom() {
        let mut state = CompletionState {
            selected: 7,
            ..Default::default()
        };
        assert!(move_selection(&mut state, 9, 8, 1));
        assert_eq!((state.selected, state.window_start), (8, 1));
        assert!(move_selection(&mut state, 9, 8, -1));
        assert_eq!((state.selected, state.window_start), (7, 1));
        for _ in 0..6 {
            assert!(move_selection(&mut state, 9, 8, -1));
        }
        assert_eq!((state.selected, state.window_start), (1, 1));
        assert!(move_selection(&mut state, 9, 8, -1));
        assert_eq!((state.selected, state.window_start), (0, 0));
    }

    #[test]
    fn page_moves_a_whole_window_and_keeps_the_row() {
        let mut state = CompletionState {
            selected: 2,
            ..Default::default()
        };
        assert!(page(&mut state, 9, 8, true));
        assert_eq!((state.selected, state.window_start), (3, 1));
        assert!(!page(&mut state, 9, 8, true));
        assert!(page(&mut state, 9, 8, false));
        assert_eq!((state.selected, state.window_start), (2, 0));
    }

    #[test]
    fn a_shorter_list_clamps_the_window_and_selection() {
        let mut state = CompletionState {
            selected: 8,
            window_start: 5,
            ..Default::default()
        };
        assert!(!move_selection(&mut state, 3, 8, 0));
        assert_eq!((state.selected, state.window_start), (2, 0));
    }
}
