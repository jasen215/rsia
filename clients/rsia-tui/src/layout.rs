//! The responsive single-column layout plan (spec 60.0 §7).
//!
//! [`plan`] turns a terminal [`Rect`] and a [`TuiView`] into named regions. It
//! never renders: the renderer reads the regions and fills cells. Degradation
//! is height-first, in the order fixed by §7.3, and width decides the status
//! rows, the hints, the degraded hint below 40 columns, and whether the
//! activity strip is visible.

use ratatui::layout::{Constraint, Layout, Rect};

use crate::TuiView;
use crate::view::{editor_row_count, strip_visible};

/// The minimum width at which the full status bar and hints are shown.
pub const MIN_WIDTH: u16 = 40;

/// The minimum height at which any layout is attempted.
pub const MIN_HEIGHT: u16 = 10;

/// The height above which the hints row is shown.
const HINTS_MIN_HEIGHT: u16 = 20;

/// Below this width the one-line `terminal too small` message cannot be drawn.
const TOO_SMALL_WIDTH: u16 = 20;

/// The transcript never shrinks below this many rows.
const TRANSCRIPT_FLOOR: u16 = 3;

/// The editor never shrinks below this many rows: one content row plus the two
/// rules above and below it.
const EDITOR_FLOOR: u16 = 3;

/// The editor never grows beyond this many rows.
const EDITOR_CAP: u16 = 8;

/// Every region of the single-column layout.
///
/// Optional regions are absent rather than zero-height, so a renderer can skip
/// them without a second condition. When [`LayoutPlan::too_small`] is set,
/// every region has height zero and the optional regions are absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayoutPlan {
    pub top_bar: Rect,
    pub transcript: Rect,
    pub activity_strip: Option<Rect>,
    pub composer_status: Option<Rect>,
    pub editor: Rect,
    pub status: Rect,
    pub hints: Option<Rect>,
    pub too_small: bool,
}

/// Computes the layout for `area`.
#[must_use]
pub fn plan(area: Rect, view: &TuiView) -> LayoutPlan {
    if area.width < TOO_SMALL_WIDTH || area.height < MIN_HEIGHT {
        return too_small(area);
    }

    let mut heights = desired_heights(area, view);
    compress(area.height, &mut heights);

    let mut constraints = Vec::with_capacity(8);
    constraints.push(Constraint::Length(heights.top_bar));
    constraints.push(Constraint::Min(TRANSCRIPT_FLOOR));

    let activity_strip_slot = push_optional(&mut constraints, heights.activity_strip);
    let composer_status_slot = push_optional(&mut constraints, heights.composer_status);

    constraints.push(Constraint::Length(heights.editor));
    constraints.push(Constraint::Length(heights.status));
    let hints_slot = push_optional(&mut constraints, heights.hints);

    let rows = Layout::vertical(constraints).split(area);
    let mut next = 2;
    let mut take = |slot: Option<usize>| {
        slot.map(|_| {
            let rect = rows[next];
            next += 1;
            rect
        })
    };

    LayoutPlan {
        top_bar: rows[0],
        transcript: rows[1],
        activity_strip: take(activity_strip_slot),
        composer_status: take(composer_status_slot),
        editor: rows[next],
        status: rows[next + 1],
        hints: hints_slot.map(|_| rows[next + 2]),
        too_small: false,
    }
}

/// The row budget before any compression pass.
#[derive(Debug, Clone, Copy)]
struct Heights {
    top_bar: u16,
    activity_strip: Option<u16>,
    composer_status: Option<u16>,
    editor: u16,
    status: u16,
    hints: Option<u16>,
}

impl Heights {
    fn fixed_rows(self) -> u16 {
        let optional = self
            .activity_strip
            .into_iter()
            .chain(self.composer_status)
            .chain(self.hints)
            .sum::<u16>();
        self.top_bar + optional + self.editor + self.status
    }
}

fn desired_heights(area: Rect, view: &TuiView) -> Heights {
    let activity_strip = strip_visible(&view.page, area.width);

    Heights {
        top_bar: 1,
        activity_strip: activity_strip.then_some(1),
        composer_status: view.shows_composer_status().then_some(1),
        editor: editor_height(&view.draft, area.width),
        status: 1,
        hints: (area.width >= MIN_WIDTH && area.height >= HINTS_MIN_HEIGHT).then_some(1),
    }
}

/// The editor grows by one row per visual draft row plus the two rules,
/// between its floor and cap.
///
/// A visual row is a hard line or a width-wrapped continuation of one, so a
/// long line grows the box even without an explicit newline.
fn editor_height(draft: &str, width: u16) -> u16 {
    let lines = u16::try_from(editor_row_count(draft, usize::from(width))).unwrap_or(u16::MAX);
    lines.saturating_add(2).clamp(EDITOR_FLOOR, EDITOR_CAP)
}

/// Applies the §7.3 yield order until the transcript floor fits.
///
/// Each pass runs only while the transcript would still fall below its floor,
/// so a tall terminal never degrades. The activity strip is one row whenever
/// it is visible; its width-driven content degradation changes no row count.
fn compress(height: u16, heights: &mut Heights) {
    let over = |heights: &Heights| heights.fixed_rows() + TRANSCRIPT_FLOOR > height;

    // 1. Hide hints.
    if over(heights) {
        heights.hints = None;
    }
    // 2. The status row is always one row, so it has no merge step.
    // 3. Drop the composer status line.
    if over(heights) {
        heights.composer_status = None;
    }
    // 4. The activity strip stays one row; its renderer already degrades by width.
    // 5. Shrink the editor to its floor.
    if over(heights) {
        heights.editor = heights.editor.min(EDITOR_FLOOR);
    }
    // 6. The transcript floor is absolute; at height >= MIN_HEIGHT the rows
    //    above always fit, so the plan never squeezes it further.
}

fn push_optional(constraints: &mut Vec<Constraint>, height: Option<u16>) -> Option<usize> {
    let height = height?;
    let slot = constraints.len();
    constraints.push(Constraint::Length(height));
    Some(slot)
}

/// The below-minimum plan: no region has any rows.
fn too_small(area: Rect) -> LayoutPlan {
    let empty = Rect::new(area.x, area.y, area.width, 0);
    LayoutPlan {
        top_bar: empty,
        transcript: empty,
        activity_strip: None,
        composer_status: None,
        editor: empty,
        status: empty,
        hints: None,
        too_small: true,
    }
}
