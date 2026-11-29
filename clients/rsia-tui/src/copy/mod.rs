//! The selection model: points, spans, and visible-text extraction.
//!
//! A selection addresses the rows of the last transcript frame
//! ([`FrameGeometry::rows`]) by `(node_id, row_in_node)`, so it survives rows
//! being prepended and scrolling without touching the viewport. Extraction
//! reads only [`FrameRow::text`], the content text without insets or padding,
//! and joins rows by the break recorded on the following row (spec 60.13
//! §3.2-§3.4).

pub mod clipboard;

pub use clipboard::{Clipboard, CopyFormat, CopyOutcome, RequestedVia, note_for};

use std::ops::Range;
use std::time::{Duration, Instant};

use ratatui::layout::Rect;
use rsia_ui_model::UiNodeId;
use tokio::time::Instant as TokioInstant;
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

use crate::view::geometry::{first_visible_row, max_scroll};
use crate::view::{FrameGeometry, FrameRow, RowBreak, SURFACE_PAD, clean_text, next_cluster_end};

/// Whether copy selection is active, and which input drives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CopyMode {
    /// Selection is inactive; mouse and keyboard copy are off.
    #[default]
    Off,
    /// A mouse drag drives the selection.
    Mouse,
    /// Copy mode is open and the keyboard drives the selection.
    Keyboard,
}

/// The direction an edge autoscroll moves the viewport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScrollDirection {
    /// Toward the first row.
    #[default]
    Up,
    /// Toward the last row.
    Down,
}

/// The armed edge autoscroll of an in-progress drag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Autoscroll {
    /// The edge being pushed against.
    pub direction: ScrollDirection,
    /// When the next one-row nudge is due.
    ///
    /// Tokio's clock, because the interactive loop's `sleep_for` and its
    /// paused-clock tests both use it. A wall-clock instant would make the
    /// 50ms cadence drift against every other loop deadline.
    pub next_at: TokioInstant,
}

/// A selection address inside the last transcript frame.
///
/// `row` is the document row, `node_id` and `row_in_node` are the stable
/// address used to relocate it, and `column` is a zero-based display column
/// inside [`FrameRow::text`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionPoint {
    /// The document row index, absolute in [`FrameGeometry::rows`].
    pub row: usize,
    /// The node that produced the row when the point was created.
    pub node_id: UiNodeId,
    /// The row's offset inside that node.
    pub row_in_node: usize,
    /// The zero-based display column inside the row's content text.
    pub column: usize,
}

/// How a [`Span`] was chosen by a click.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpanKind {
    /// A double click: one word.
    Word,
    /// A triple click: one logical line, including its soft-wrapped rows.
    Line,
}

/// A selection range produced by a double or triple click.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    /// The inclusive start point.
    pub lo: SelectionPoint,
    /// The exclusive end point; extraction includes the cluster it covers.
    pub hi: SelectionPoint,
    /// How the span was chosen.
    pub kind: SpanKind,
}

/// The longest gap between two clicks on the same cell.
const CLICK_WINDOW: Duration = Duration::from_millis(400);

/// How long the edge autoscroll waits between one-row nudges.
const AUTOSCROLL_INTERVAL: Duration = Duration::from_millis(50);

/// Counts repeated clicks on one cell so a release can pick word or line mode.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClickTracker {
    last: Option<(SelectionPoint, Instant)>,
    count: u8,
}

impl ClickTracker {
    /// Registers a click at `point` and returns the run length, wrapping after 3.
    ///
    /// A click counts only when it lands on the same cell as the previous one
    /// and arrives within [`CLICK_WINDOW`]; anything else starts a new run.
    pub fn register(&mut self, point: &SelectionPoint, now: Instant) -> u8 {
        let repeats = self.last.as_ref().is_some_and(|(last, at)| {
            same_cell(last, point) && now.saturating_duration_since(*at) <= CLICK_WINDOW
        });
        let count = if repeats && self.count < 3 {
            self.count + 1
        } else {
            1
        };
        self.count = count;
        self.last = Some((point.clone(), now));
        count
    }
}

/// The selection state carried by the input layer.
///
/// [`CopyState::normalized`] relocates both ends against the current rows
/// before anyone reads them, so prepended rows, collapsed cards, and detail
/// changes never strand a stale row index. A node that disappeared drops the
/// selection instead.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CopyState {
    /// Whether selection is off, driven by the mouse, or driven by the keyboard.
    pub mode: CopyMode,
    /// The point the selection started at.
    pub anchor: Option<SelectionPoint>,
    /// The point the pointer or keyboard is currently at.
    pub focus: Option<SelectionPoint>,
    /// A pressed cell that has not become a drag yet.
    pub pressed: Option<SelectionPoint>,
    /// Repeated-click counting for word and line selection.
    pub click: ClickTracker,
    /// The word or line range a double or triple click selected.
    pub anchor_span: Option<Span>,
    /// Whether the current far end was placed by the pointer.
    ///
    /// A pointer end is widened to include its cluster in [`Self::range`]; a
    /// word, line, or keyboard end already names an exact boundary.
    pub pointer_end: bool,
    /// An armed edge autoscroll, if the drag is pushing against an edge.
    pub autoscroll: Option<Autoscroll>,
}

impl CopyState {
    /// Starts a mouse press at `point`, counting it as `clicks` repeated clicks.
    ///
    /// A single click records only `pressed` and the anchor; `focus` stays
    /// unset until the pointer actually moves, so a click never becomes a
    /// one-cell selection (spec 60.13 §3.2 rule 2). A repeated click sets the
    /// focus to the pressed cell as the initial range; the caller attaches the
    /// word or line span with [`Self::set_span`].
    ///
    pub fn press(&mut self, point: SelectionPoint, clicks: u8) {
        self.mode = CopyMode::Mouse;
        self.pressed = Some(point.clone());
        self.anchor = Some(point.clone());
        self.focus = (clicks >= 2).then_some(point);
        self.anchor_span = None;
        // A press is always a pointer gesture until a span replaces it.
        self.pointer_end = true;
        self.autoscroll = None;
    }

    /// Attaches the word or line span a double or triple click selected.
    ///
    /// The span becomes the selection; a later reverse drag keeps
    /// [`Self::anchor_span`] and only moves the focus.
    pub fn set_span(&mut self, span: Option<Span>) {
        match span {
            Some(span) => {
                self.anchor = Some(span.lo.clone());
                self.focus = Some(span.hi.clone());
                self.anchor_span = Some(span);
                // The span's far end is an exact cluster boundary, so it must
                // not be widened (spec 60.13 AC-7).
                self.pointer_end = false;
            }
            None => {
                self.anchor_span = None;
                // Without a span the far end is the pointer's again.
                self.pointer_end = self.mode == CopyMode::Mouse;
            }
        }
    }

    /// Moves the focus to `point` during a drag.
    ///
    /// Returns `false` when the pointer is still on the pressed cell, which
    /// several terminals report as a `Drag` right after `Down`; such a drag
    /// must not turn a click into a one-cell selection (spec 60.13 §3.2 rule
    /// 3). A pointer that moved away and came back to that cell collapses to
    /// a click again, unless the gesture is a word or line span. It also
    /// returns `false` before any press, so a stray drag outside the
    /// transcript cannot start a selection.
    ///
    /// When a word or line span is active, the new focus is unioned with the
    /// span, so a reverse drag keeps the whole word or line it started on.
    pub fn drag(&mut self, point: SelectionPoint) -> bool {
        let Some(pressed) = self.pressed.clone() else {
            return false;
        };
        if same_cell(&pressed, &point) {
            if let Some(span) = self.anchor_span.clone() {
                // Back on the press cell, the union reduces to the span again,
                // so a word or line highlight shrinks instead of keeping the
                // wider range the pointer dragged out.
                let (start, end) = union_with_span(&span, &point);
                let changed =
                    self.anchor.as_ref() != Some(&start) || self.focus.as_ref() != Some(&end);
                self.anchor = Some(start);
                self.focus = Some(end);
                // The far end is the span's exact boundary again, so it must
                // not be widened to include a cluster.
                self.pointer_end = false;
                return changed;
            }
            // Moving out and back to the press cell is a click again; the
            // repaint shrinks the highlight back to nothing.
            let collapsed = self.focus.take().is_some();
            self.anchor = Some(pressed);
            return collapsed;
        }
        if let Some(span) = self.anchor_span.clone() {
            let (start, end) = union_with_span(&span, &point);
            self.anchor = Some(start);
            self.focus = Some(end);
            // Dragging out of a span puts the pointer back in charge of the
            // far end, so the character it stops on joins the selection.
            self.pointer_end = true;
            return true;
        }
        if self.focus.is_none() {
            self.anchor = Some(pressed);
        }
        self.focus = Some(point);
        self.pointer_end = true;
        true
    }

    /// Ends a mouse gesture and reports whether a range remains to copy.
    ///
    /// Only a real press can end a selection: a stray `Up` with no press
    /// leaves a retained selection (for example after a failed copy) alone
    /// and copies nothing. A press that never moved is a click: the
    /// selection is cleared and `false` is returned so the caller copies
    /// nothing. A real selection keeps its anchor and focus for the caller
    /// to extract and copy.
    ///
    /// The caller then reads [`Self::range`], so the mouse release path and
    /// every other copy path hand the clipboard the same text the highlight
    /// shows (spec 60.13 AC-7).
    pub fn release(&mut self) -> bool {
        if self.pressed.take().is_none() {
            return false;
        }
        self.autoscroll = None;
        if !self.has_selection() {
            self.clear();
            return false;
        }
        true
    }

    /// Arms or disarms the edge autoscroll of an in-progress drag.
    ///
    /// The tick itself belongs to the input layer; this only records the
    /// direction and the instant the next nudge is due. Entering the edge
    /// nudges one row immediately, so the first scheduled nudge waits one full
    /// [`AUTOSCROLL_INTERVAL`] instead of firing at once.
    pub fn set_autoscroll(&mut self, direction: Option<ScrollDirection>, now: TokioInstant) {
        self.autoscroll = direction.map(|direction| Autoscroll {
            direction,
            next_at: now + AUTOSCROLL_INTERVAL,
        });
    }

    /// When the next edge nudge is due, if an autoscroll is armed.
    #[must_use]
    pub fn autoscroll_deadline(&self) -> Option<TokioInstant> {
        self.autoscroll.map(|autoscroll| autoscroll.next_at)
    }

    /// Moves the viewport one row in the armed direction and pins the focus to
    /// the edge row the pointer is pushing against.
    ///
    /// `Down` walks toward newer rows and needs scroll room above zero; `Up`
    /// walks toward older rows and only moves while the window is not already
    /// at the oldest row. The column of the current focus is preserved, clamped
    /// to the new edge row's text width. An autoscroll that cannot move
    /// disarms: it would otherwise wake the loop every [`AUTOSCROLL_INTERVAL`]
    /// for nothing.
    ///
    /// Returns whether the viewport or focus changed.
    pub fn tick_autoscroll(
        &mut self,
        rows: &[FrameRow],
        area: Rect,
        transcript_scroll: &mut usize,
    ) -> bool {
        let Some(autoscroll) = self.autoscroll else {
            return false;
        };
        let height = usize::from(area.height);
        let Some(last_row) = rows.len().checked_sub(1) else {
            self.autoscroll = None;
            return false;
        };
        if height == 0 {
            self.autoscroll = None;
            return false;
        }
        let ceiling = max_scroll(rows.len(), area.height);
        let scroll = *transcript_scroll;
        let next_scroll = match autoscroll.direction {
            ScrollDirection::Down => scroll.checked_sub(1),
            ScrollDirection::Up => (scroll < ceiling).then(|| scroll.saturating_add(1)),
        };
        let Some(next_scroll) = next_scroll else {
            self.autoscroll = None;
            return false;
        };

        *transcript_scroll = next_scroll;
        let first = first_visible_row(rows.len(), area.height, next_scroll);
        let row = match autoscroll.direction {
            ScrollDirection::Up => first.min(last_row),
            ScrollDirection::Down => first.saturating_add(height - 1).min(last_row),
        };
        let column = self.focus.as_ref().map_or(0, |focus| focus.column);
        self.focus = Some(point_for_row(rows, row, column));
        self.autoscroll = Some(Autoscroll {
            direction: autoscroll.direction,
            next_at: TokioInstant::now() + AUTOSCROLL_INTERVAL,
        });
        true
    }

    /// The selection ordered so start is at or before end, relocated to `rows`.
    ///
    /// Returns `None` when either end is unset or its node is gone. This is pure
    /// relocation and ordering; [`Self::range`] is the copy range.
    #[must_use]
    pub fn normalized(&self, rows: &[FrameRow]) -> Option<(SelectionPoint, SelectionPoint)> {
        let anchor = relocate(rows, self.anchor.as_ref()?)?;
        let focus = relocate(rows, self.focus.as_ref()?)?;
        Some(order(anchor, focus))
    }

    /// The range highlight and every copy path read: [`Self::normalized`], with
    /// a pointer-chosen end widened to include the cluster under the pointer.
    ///
    /// A terminal reports whole cells only, so a drag that stops on a character
    /// cannot mean "everything before it" (spec 60.13 §3.3.1). Only an end the
    /// pointer actually placed is widened; a word or line span, and a keyboard
    /// selection, already name exact cluster boundaries and stay exclusive.
    #[must_use]
    pub fn range(&self, rows: &[FrameRow]) -> Option<(SelectionPoint, SelectionPoint)> {
        let (start, mut end) = self.normalized(rows)?;
        if self.pointer_end && end.row < rows.len() {
            let text = clean_text(&rows[end.row].text);
            end.column = cluster_end_at_or_after(&text, end.column);
        }
        Some((start, end))
    }

    /// Whether both ends are set and they address different cells.
    #[must_use]
    pub fn has_selection(&self) -> bool {
        self.anchor
            .as_ref()
            .zip(self.focus.as_ref())
            .is_some_and(|(anchor, focus)| !same_cell(anchor, focus))
    }

    /// Drops the selection, any pending press, span, and autoscroll.
    ///
    /// The copy mode itself is kept: leaving mouse or keyboard copy mode is
    /// the caller's decision, while clearing is a hit-test failure or a
    /// completed copy.
    pub fn clear(&mut self) {
        self.anchor = None;
        self.focus = None;
        self.pressed = None;
        self.anchor_span = None;
        self.pointer_end = false;
        self.autoscroll = None;
    }
}

/// Relocates `point` to the row with the same `(node_id, row_in_node)`.
///
/// Returns `None` only when the node is gone. When the node still exists but
/// has fewer rows, the point clamps to the node's last row. The column is
/// clamped to the relocated row's display width.
#[must_use]
pub fn relocate(rows: &[FrameRow], point: &SelectionPoint) -> Option<SelectionPoint> {
    let first = rows.iter().position(|row| row.node_id == point.node_id)?;
    let (_, last) = node_bounds(rows, first);
    let row = first.saturating_add(point.row_in_node).min(last);
    Some(point_for_row(rows, row, point.column))
}

/// Extracts the visible text covered by `start..=end`.
///
/// Both points are relocated first. Each row is sanitized with [`clean_text`]
/// before the column math, so a selection that starts after a zero-width escape
/// can never slice into an unprocessed escape payload. Each sanitized row is
/// then cut at cluster boundaries: the start column snaps to the start of its
/// cluster, while the end column excludes a cluster it starts exactly on and
/// includes a cluster it lands inside (or the row's full width). Rows are joined
/// by the *next* row's [`RowBreak`], leading and trailing whitespace-only rows
/// are dropped, and the joined result passes through [`clean_text`] again
/// (idempotent). Returns `None` for an empty or whitespace-only selection.
#[must_use]
pub fn extract_text(
    rows: &[FrameRow],
    start: &SelectionPoint,
    end: &SelectionPoint,
) -> Option<String> {
    let start = relocate(rows, start)?;
    let end = relocate(rows, end)?;
    let (start, end) = order(start, end);

    let mut pieces = Vec::with_capacity(end.row - start.row + 1);
    for (offset, frame_row) in rows[start.row..=end.row].iter().enumerate() {
        let text = clean_text(&frame_row.text);
        let lo_column = if offset == 0 { start.column } else { 0 };
        let hi_column = if start.row + offset == end.row {
            end.column
        } else {
            usize::MAX
        };
        let (lo, hi) = selected_cluster_range(&text, lo_column, hi_column);
        pieces.push(text[lo..hi].to_string());
    }

    let first = pieces.iter().position(|piece| !piece.trim().is_empty())?;
    let last = pieces.iter().rposition(|piece| !piece.trim().is_empty())?;
    let mut out = String::new();
    for index in first..=last {
        if index > first {
            out.push_str(separator(rows[start.row + index].row_break));
        }
        out.push_str(&pieces[index]);
    }

    let cleaned = clean_text(&out);
    (!cleaned.trim().is_empty()).then_some(cleaned)
}

/// Maps a terminal cell to a selection point in `geometry`.
///
/// Returns `None` outside [`FrameGeometry::area`] and for an empty document.
/// The row is clamped to the last document row and the column to the row's
/// display width, so a click in the padding still names a real cell.
///
/// `area` is the draw rect, and every row's content starts [`SURFACE_PAD`]
/// columns inside it, so that inset is subtracted here. Without it the pointer
/// column is off by the inset and a drag that starts on the first character
/// drops the leading characters (spec 60.13 §3.1, §3.3 rule 2).
///
/// The returned column is the *start* of the cluster under the pointer, which
/// is what an anchor needs. A pointer range end is widened to include its
/// cluster by [`CopyState::range`] (spec 60.13 §3.3.1).
#[must_use]
pub fn point_at(geometry: &FrameGeometry, column: u16, row: u16) -> Option<SelectionPoint> {
    let area = geometry.area;
    let inside = column >= area.x
        && column < area.x.saturating_add(area.width)
        && row >= area.y
        && row < area.y.saturating_add(area.height);
    if !inside {
        return None;
    }

    let last = geometry.rows.len().checked_sub(1)?;
    let document_row = geometry
        .first_visible_row
        .saturating_add(usize::from(row - area.y))
        .min(last);
    let column = usize::from(column - area.x).saturating_sub(SURFACE_PAD);
    Some(point_for_row(&geometry.rows, document_row, column))
}

/// The exclusive end column of the cluster covering `column`.
///
/// Widening a pointer range end with this makes the half-open extraction and
/// highlight include the whole cluster the pointer stopped on (spec 60.13
/// §3.3.1). It is [`cluster_end_for_end_column`] moved one column right: a
/// column exactly on a cluster start must include that cluster, so asking for
/// the end of column `column + 1` gives the covering cluster's end.
fn cluster_end_at_or_after(text: &str, column: usize) -> usize {
    text[..cluster_end_for_end_column(text, column.saturating_add(1))].width()
}

/// The word under `point`, including rows joined by [`RowBreak::SoftConcat`].
///
/// Rows are sanitized with [`clean_text`] before the word search. A punctuation
/// or control sequence under the point returns a one-cluster span; only a
/// whitespace-only segment yields `None`.
#[must_use]
pub fn word_span(rows: &[FrameRow], point: &SelectionPoint) -> Option<Span> {
    let point = relocate(rows, point)?;
    let (group_lo, group_hi) = concat_group(rows, point.row);
    let sanitized: Vec<String> = rows[group_lo..=group_hi]
        .iter()
        .map(|row| clean_text(&row.text))
        .collect();
    let texts: Vec<&str> = sanitized.iter().map(String::as_str).collect();

    let mut combined = String::new();
    let mut offset = 0;
    for (index, text) in texts.iter().enumerate() {
        if group_lo + index == point.row {
            offset = combined.width();
        }
        combined.push_str(text);
    }

    let (cluster_start, _) = cluster_at(&combined, offset + point.column);
    let range = word_range(&combined, cluster_start)?;
    if combined[range.clone()].trim().is_empty() {
        return None;
    }
    let (lo_row, lo_column) = map_byte(&texts, group_lo, range.start, false);
    let (hi_row, hi_column) = map_byte(&texts, group_lo, range.end, true);
    Some(Span {
        lo: point_for_row(rows, lo_row, lo_column),
        hi: point_for_row(rows, hi_row, hi_column),
        kind: SpanKind::Word,
    })
}

/// The logical line under `point`, expanded over its soft-wrapped rows.
#[must_use]
pub fn line_span(rows: &[FrameRow], point: &SelectionPoint) -> Option<Span> {
    let point = relocate(rows, point)?;

    let mut lo_row = point.row;
    while lo_row > 0
        && rows[lo_row].row_break != RowBreak::Hard
        && rows[lo_row - 1].node_id == rows[lo_row].node_id
    {
        lo_row -= 1;
    }
    let mut hi_row = point.row;
    while hi_row + 1 < rows.len()
        && rows[hi_row + 1].row_break != RowBreak::Hard
        && rows[hi_row + 1].node_id == rows[hi_row].node_id
    {
        hi_row += 1;
    }

    Some(Span {
        lo: point_for_row(rows, lo_row, 0),
        hi: point_for_row(rows, hi_row, clean_text(&rows[hi_row].text).width()),
        kind: SpanKind::Line,
    })
}

/// Orders two points by `(row, column)`.
fn order(start: SelectionPoint, end: SelectionPoint) -> (SelectionPoint, SelectionPoint) {
    if (start.row, start.column) <= (end.row, end.column) {
        (start, end)
    } else {
        (end, start)
    }
}

/// The union of a word or line span and a drag point.
///
/// The result always starts at or before the end, so a reverse drag keeps
/// the span's near edge instead of shrinking to the pointer.
fn union_with_span(span: &Span, point: &SelectionPoint) -> (SelectionPoint, SelectionPoint) {
    let position = |p: &SelectionPoint| (p.row, p.column);
    let start = if position(point) < position(&span.lo) {
        point.clone()
    } else {
        span.lo.clone()
    };
    let end = if position(point) > position(&span.hi) {
        point.clone()
    } else {
        span.hi.clone()
    };
    (start, end)
}

/// Whether two points address the same cell, ignoring which node produced it.
fn same_cell(a: &SelectionPoint, b: &SelectionPoint) -> bool {
    a.row == b.row && a.column == b.column
}

/// Builds the point for `row` and `column`, clamping the column and deriving
/// `row_in_node` from the node's first row.
pub(crate) fn point_for_row(rows: &[FrameRow], row: usize, column: usize) -> SelectionPoint {
    let (first, _) = node_bounds(rows, row);
    let width = clean_text(&rows[row].text).width();
    SelectionPoint {
        row,
        node_id: rows[row].node_id.clone(),
        row_in_node: row - first,
        column: column.min(width),
    }
}

/// The inclusive row range of the node that owns `row`.
///
/// The rows of one node are contiguous, so this is also the node's row count.
fn node_bounds(rows: &[FrameRow], row: usize) -> (usize, usize) {
    let node_id = &rows[row].node_id;
    let mut lo = row;
    while lo > 0 && rows[lo - 1].node_id == *node_id {
        lo -= 1;
    }
    let mut hi = row;
    while hi + 1 < rows.len() && rows[hi + 1].node_id == *node_id {
        hi += 1;
    }
    (lo, hi)
}

/// The row range that [`RowBreak::SoftConcat`] joins into one run.
fn concat_group(rows: &[FrameRow], row: usize) -> (usize, usize) {
    let mut lo = row;
    while lo > 0
        && rows[lo].row_break == RowBreak::SoftConcat
        && rows[lo - 1].node_id == rows[lo].node_id
    {
        lo -= 1;
    }
    let mut hi = row;
    while hi + 1 < rows.len()
        && rows[hi + 1].row_break == RowBreak::SoftConcat
        && rows[hi + 1].node_id == rows[hi].node_id
    {
        hi += 1;
    }
    (lo, hi)
}

/// The join inserted before a row with `row_break`.
fn separator(row_break: RowBreak) -> &'static str {
    match row_break {
        RowBreak::Hard => "\n",
        RowBreak::SoftSpace => " ",
        RowBreak::SoftConcat => "",
    }
}

/// Maps a display-column range to the byte range of the clusters it covers.
///
/// The start snaps to the start of the cluster it lands in. The end excludes a
/// cluster it starts exactly on, includes a cluster it lands inside, and
/// includes every remaining cluster at or past the row's width (spec 60.13
/// §3.2). Highlight and extraction both call this, so a highlighted cell is
/// exactly a copied cell (AC-7). The returned indices are on character
/// boundaries and `lo <= hi`.
pub(crate) fn selected_cluster_range(
    text: &str,
    start_column: usize,
    end_column: usize,
) -> (usize, usize) {
    let (lo, _) = cluster_at(text, start_column);
    let hi = cluster_end_for_end_column(text, end_column).max(lo);
    (lo, hi)
}

/// The byte range of the display cluster covering `column`.
///
/// A column past the end returns `(text.len(), text.len())`; the returned range
/// is always on character boundaries.
fn cluster_at(text: &str, column: usize) -> (usize, usize) {
    let mut start = 0;
    let mut used = 0usize;
    while start < text.len() {
        let end = next_cluster_end(text, start);
        if end <= start {
            break;
        }
        let width = text[start..end].width();
        if used.saturating_add(width) > column {
            return (start, end);
        }
        used = used.saturating_add(width);
        start = end;
    }
    (text.len(), text.len())
}

/// The exclusive byte end for an end column.
///
/// A column exactly on a cluster start excludes that cluster, so selecting up
/// to the start of a word's trailing space copies the word alone. A column
/// inside a cluster includes the whole cluster, and a column at or past the
/// row's display width includes every remaining cluster.
fn cluster_end_for_end_column(text: &str, column: usize) -> usize {
    let mut start = 0;
    let mut used = 0usize;
    while start < text.len() {
        let end = next_cluster_end(text, start);
        if end <= start {
            break;
        }
        if used == column {
            return start;
        }
        let width = text[start..end].width();
        if used.saturating_add(width) > column {
            return end;
        }
        used = used.saturating_add(width);
        start = end;
    }
    text.len()
}

/// The byte range of the word segment containing `byte`.
fn word_range(text: &str, byte: usize) -> Option<Range<usize>> {
    let mut start = 0;
    for word in text.split_word_bounds() {
        let end = start + word.len();
        if byte < end {
            return Some(start..end);
        }
        start = end;
    }
    None
}

/// Maps a byte offset inside the joined `texts` (starting at row `base`) back
/// to `(row, column)`.
///
/// With `end`, the offset is an exclusive end: a zero-width offset on a row
/// boundary belongs to the row before it, so a word ending on the last cluster
/// of a row does not map into the next row.
fn map_byte(texts: &[&str], base: usize, byte: usize, end: bool) -> (usize, usize) {
    if end && byte == 0 {
        return (base, 0);
    }
    let mut consumed = 0;
    for (offset, text) in texts.iter().enumerate() {
        let len = text.len();
        let contains = if end {
            byte > consumed && byte <= consumed + len
        } else {
            byte < consumed + len
        };
        if contains {
            let relative = byte - consumed;
            return (base + offset, text[..relative].width());
        }
        consumed += len;
    }
    match texts.last() {
        Some(text) => (base + texts.len() - 1, text.width()),
        None => (base, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::text::Line;
    use rsia_ui_model::UiNodeId;
    use std::time::{Duration, Instant};

    fn row(id: &str, text: &str, row_break: RowBreak) -> FrameRow {
        FrameRow {
            node_id: UiNodeId(id.to_string()),
            line: Line::from(text.to_string()),
            soft_wrap: row_break != RowBreak::Hard,
            text: text.to_string(),
            row_break,
        }
    }

    fn point(row: usize, column: usize) -> SelectionPoint {
        SelectionPoint {
            row,
            node_id: UiNodeId("a".to_string()),
            row_in_node: row,
            column,
        }
    }

    #[test]
    fn extraction_reinserts_a_space_at_a_soft_space_break() {
        let rows = vec![
            row("a", "hello", RowBreak::Hard),
            row("a", "world", RowBreak::SoftSpace),
        ];
        let start = point(0, 0);
        let end = point(1, 5);
        assert_eq!(
            extract_text(&rows, &start, &end).as_deref(),
            Some("hello world")
        );
    }

    #[test]
    fn extraction_does_not_split_a_wide_cluster() {
        let rows = vec![row("a", "中x", RowBreak::Hard)];
        let start = point(0, 1);
        let end = point(0, 1);
        assert_eq!(extract_text(&rows, &start, &end).as_deref(), Some("中"));
    }

    #[test]
    fn extraction_keeps_leading_indent_and_drops_padding_spaces() {
        let rows = vec![row("a", "    code", RowBreak::Hard)];
        let start = point(0, 0);
        let end = point(0, 8);
        assert_eq!(
            extract_text(&rows, &start, &end).as_deref(),
            Some("    code")
        );
    }

    #[test]
    fn extraction_strips_terminal_control_sequences() {
        let rows = vec![row(
            "a",
            "red\u{1b}[31mtext\u{1b}]52;c;payload\u{7}",
            RowBreak::Hard,
        )];
        let start = point(0, 0);
        let end = point(0, 40);
        assert_eq!(
            extract_text(&rows, &start, &end).as_deref(),
            Some("redtext")
        );
    }

    #[test]
    fn word_and_line_spans_cover_the_expected_columns() {
        let rows = vec![
            row("a", "one two", RowBreak::Hard),
            row("a", "three", RowBreak::SoftSpace),
            row("a", "four", RowBreak::Hard),
        ];
        let word = word_span(&rows, &point(0, 5)).expect("word");
        assert_eq!((word.lo.column, word.hi.column), (4, 7));
        let line = line_span(&rows, &point(1, 1)).expect("line");
        assert_eq!((line.lo.row, line.hi.row), (0, 1));
    }

    #[test]
    fn click_counts_wrap_after_three_and_reset_after_400ms() {
        let mut click = ClickTracker::default();
        let start = Instant::now();
        let p = point(0, 0);
        assert_eq!(click.register(&p, start), 1);
        assert_eq!(click.register(&p, start + Duration::from_millis(100)), 2);
        assert_eq!(click.register(&p, start + Duration::from_millis(200)), 3);
        assert_eq!(click.register(&p, start + Duration::from_millis(300)), 1);
        assert_eq!(click.register(&p, start + Duration::from_millis(800)), 1);
        assert_eq!(
            click.register(&point(1, 0), start + Duration::from_millis(900)),
            1
        );
    }

    #[test]
    fn point_at_rejects_an_empty_document_and_the_area_outside() {
        let empty = FrameGeometry {
            area: ratatui::layout::Rect::new(0, 0, 40, 10),
            first_visible_row: 0,
            revision: 0,
            rows: Vec::new(),
        };
        assert!(point_at(&empty, 1, 1).is_none());
        let rows = vec![row("a", "text", RowBreak::Hard)];
        let geometry = FrameGeometry { rows, ..empty };
        assert!(point_at(&geometry, 0, 0).is_some());
        assert!(point_at(&geometry, 99, 0).is_none());
    }

    #[test]
    fn relocation_follows_a_node_after_rows_are_prepended() {
        let new = vec![
            row("b", "b1", RowBreak::Hard),
            row("a", "a1", RowBreak::Hard),
            row("a", "a2", RowBreak::Hard),
        ];
        assert_eq!(relocate(&new, &point(1, 0)).map(|p| p.row), Some(2));
        assert!(
            relocate(
                &new,
                &SelectionPoint {
                    node_id: UiNodeId("gone".into()),
                    ..point(0, 0)
                }
            )
            .is_none()
        );
    }

    #[test]
    fn normalized_swaps_reversed_points_and_drops_a_missing_node() {
        let rows = vec![
            row("a", "one", RowBreak::Hard),
            row("a", "two", RowBreak::Hard),
        ];
        let mut state = CopyState {
            anchor: Some(point(1, 2)),
            focus: Some(point(0, 1)),
            ..CopyState::default()
        };
        let (start, end) = state.normalized(&rows).expect("range");
        assert_eq!((start.row, start.column, end.row, end.column), (0, 1, 1, 2));
        state.focus = Some(SelectionPoint {
            node_id: UiNodeId("gone".into()),
            ..point(0, 0)
        });
        assert!(state.normalized(&rows).is_none());
    }

    #[test]
    fn point_at_clamps_to_the_last_row_and_the_text_width() {
        let geometry = FrameGeometry {
            area: ratatui::layout::Rect::new(0, 0, 40, 10),
            first_visible_row: 0,
            revision: 0,
            rows: vec![row("a", "ab", RowBreak::Hard)],
        };
        let hit = point_at(&geometry, 35, 7).expect("point");
        assert_eq!((hit.row, hit.row_in_node, hit.column), (0, 0, 2));
    }

    #[test]
    fn word_span_joins_a_hard_split_word() {
        let rows = vec![
            row("a", "abcd", RowBreak::Hard),
            row("a", "efgh", RowBreak::SoftConcat),
        ];
        let span = word_span(&rows, &point(1, 1)).expect("word");
        assert_eq!(
            (span.lo.row, span.lo.column, span.hi.row, span.hi.column),
            (0, 0, 1, 4)
        );
        assert_eq!(span.kind, SpanKind::Word);
    }

    #[test]
    fn has_selection_needs_two_distinct_points() {
        let mut state = CopyState::default();
        assert!(!state.has_selection());
        state.anchor = Some(point(0, 0));
        assert!(!state.has_selection());
        state.focus = Some(point(0, 1));
        assert!(state.has_selection());
        state.clear();
        assert!(!state.has_selection());
    }

    #[test]
    fn word_span_inside_a_soft_concat_group_ends_at_the_word() {
        let rows = vec![
            row("a", "abcde", RowBreak::Hard),
            row("a", "f gh ij", RowBreak::SoftConcat),
        ];
        let span = word_span(&rows, &point(1, 2)).expect("word");
        assert_eq!(
            (span.lo.row, span.lo.column, span.hi.row, span.hi.column),
            (1, 2, 1, 4)
        );
    }

    #[test]
    fn word_span_ends_on_a_soft_concat_boundary() {
        let rows = vec![
            row("a", "ab", RowBreak::Hard),
            row("a", " gh", RowBreak::SoftConcat),
        ];
        let span = word_span(&rows, &point(0, 0)).expect("word");
        assert_eq!(
            (span.lo.row, span.lo.column, span.hi.row, span.hi.column),
            (0, 0, 0, 2)
        );
        assert_eq!(
            extract_text(&rows, &span.lo, &span.hi).as_deref(),
            Some("ab")
        );
    }

    #[test]
    fn extraction_after_a_zero_width_escape_never_leaks_its_payload() {
        let rows = vec![row("a", "red\u{1b}]52;c;payload\u{7}", RowBreak::Hard)];
        let start = point(0, 3);
        let end = point(0, usize::MAX);
        assert_eq!(extract_text(&rows, &start, &end), None);

        let word = word_span(&rows, &point(0, 1)).expect("word");
        assert_eq!(
            extract_text(&rows, &word.lo, &word.hi).as_deref(),
            Some("red")
        );
    }

    #[test]
    fn extraction_uses_a_newline_for_hard_and_nothing_for_soft_concat() {
        let rows = vec![
            row("a", "a", RowBreak::Hard),
            row("a", "b", RowBreak::SoftConcat),
            row("a", "c", RowBreak::Hard),
        ];
        assert_eq!(
            extract_text(&rows, &point(0, 0), &point(2, 1)).as_deref(),
            Some("ab\nc")
        );
    }

    #[test]
    fn extraction_drops_leading_and_trailing_blank_rows() {
        let rows = vec![
            row("a", "  ", RowBreak::Hard),
            row("a", "text", RowBreak::Hard),
            row("a", "   ", RowBreak::Hard),
        ];
        assert_eq!(
            extract_text(&rows, &point(0, 0), &point(2, 3)).as_deref(),
            Some("text")
        );
    }

    #[test]
    fn a_whitespace_only_selection_returns_none() {
        let rows = vec![row("a", "      ", RowBreak::Hard)];
        assert_eq!(extract_text(&rows, &point(0, 0), &point(0, 6)), None);
    }

    #[test]
    fn point_at_offsets_by_the_first_visible_row() {
        let geometry = FrameGeometry {
            area: ratatui::layout::Rect::new(4, 2, 40, 10),
            first_visible_row: 3,
            revision: 0,
            rows: vec![
                row("a", "zero", RowBreak::Hard),
                row("a", "one", RowBreak::Hard),
                row("a", "two", RowBreak::Hard),
                row("a", "three", RowBreak::Hard),
                row("a", "four", RowBreak::Hard),
            ],
        };
        // Cell x=6 is 2 inside `area.x = 4`, which is entirely the surface
        // inset, so it lands on content column 0 of the row under the pointer.
        let hit = point_at(&geometry, 6, 3).expect("point");
        assert_eq!((hit.row, hit.row_in_node, hit.column), (4, 4, 0));
        // Two cells past the inset reaches content column 2.
        let hit = point_at(&geometry, 8, 3).expect("point");
        assert_eq!((hit.row, hit.row_in_node, hit.column), (4, 4, 2));
    }

    #[test]
    fn relocation_clamps_to_the_last_row_of_a_shrunken_node() {
        let rows = vec![row("a", "only", RowBreak::Hard)];
        let relocated = relocate(&rows, &point(5, 2)).expect("relocated");
        assert_eq!((relocated.row, relocated.row_in_node), (0, 0));
    }

    #[test]
    fn a_word_span_ends_before_the_following_space() {
        let rows = vec![row("a", "one two", RowBreak::Hard)];
        let span = word_span(&rows, &point(0, 1)).expect("word");
        assert_eq!((span.lo.column, span.hi.column), (0, 3));
        assert_eq!(
            extract_text(&rows, &span.lo, &span.hi).as_deref(),
            Some("one")
        );
    }

    #[test]
    fn an_end_inside_a_wide_cluster_includes_it() {
        let rows = vec![row("a", "中x", RowBreak::Hard)];
        let start = point(0, 0);
        let end = point(0, 1);
        assert_eq!(extract_text(&rows, &start, &end).as_deref(), Some("中"));
    }

    #[test]
    fn an_end_at_the_row_width_includes_the_final_cluster() {
        let rows = vec![row("a", "ab中", RowBreak::Hard)];
        let start = point(0, 0);
        let end = point(0, 4);
        assert_eq!(extract_text(&rows, &start, &end).as_deref(), Some("ab中"));
    }

    #[test]
    fn point_at_clamps_to_the_sanitized_width_of_a_tab_row() {
        let geometry = FrameGeometry {
            area: ratatui::layout::Rect::new(0, 0, 40, 10),
            first_visible_row: 0,
            revision: 0,
            rows: vec![row("a", "a\tb", RowBreak::Hard)],
        };
        // "a\tb" sanitizes to "a   b" (5 cells). Cell 3 is inside that row and,
        // with the surface inset removed, is content column 1.
        let hit = point_at(&geometry, 3, 0).expect("point");
        assert_eq!(hit.column, 1);
        // Past the row's sanitized width the column clamps to the full width.
        let past = point_at(&geometry, 20, 0).expect("point");
        assert_eq!(past.column, 5);
    }

    /// AC-1 (v1.1): the recorded `area` includes the surface inset, so hitting
    /// a cell must subtract it. Without this the first character of a row is
    /// unreachable and every drag drops the leading characters.
    #[test]
    fn point_at_subtracts_the_surface_inset() {
        let geometry = FrameGeometry {
            area: ratatui::layout::Rect::new(0, 0, 40, 10),
            first_visible_row: 0,
            revision: 0,
            rows: vec![row("a", "abcdefghij", RowBreak::Hard)],
        };
        // The first character is drawn at cell `SURFACE_PAD`, not at cell 0.
        let first = point_at(&geometry, SURFACE_PAD as u16, 0).expect("first");
        assert_eq!(first.column, 0, "the first drawn cell is content column 0");
        // A click in the left inset belongs to content column 0, not column N.
        let inside_inset = point_at(&geometry, 0, 0).expect("inset");
        assert_eq!(inside_inset.column, 0);
        // Cell and content column stay offset by the inset for the rest of the row.
        let fifth = point_at(&geometry, SURFACE_PAD as u16 + 5, 0).expect("fifth");
        assert_eq!(fifth.column, 5);
    }

    /// AC-2b: a drag that starts on the first character and ends on the last
    /// copies the whole row, first and last characters included.
    #[test]
    fn a_pointer_drag_across_a_row_copies_every_character() {
        let source = "abcdefghij";
        let geometry = FrameGeometry {
            area: ratatui::layout::Rect::new(0, 0, 40, 10),
            first_visible_row: 0,
            revision: 0,
            rows: vec![row("a", source, RowBreak::Hard)],
        };
        let start = point_at(&geometry, SURFACE_PAD as u16, 0).expect("start");
        let last_cell = SURFACE_PAD as u16 + u16::try_from(source.len()).unwrap() - 1;
        let end = point_at(&geometry, last_cell, 0).expect("end");
        let mut state = CopyState::default();
        state.press(start, 1);
        assert!(state.drag(end));
        let (lo, hi) = state.range(&geometry.rows).expect("range");
        assert_eq!(
            extract_text(&geometry.rows, &lo, &hi).as_deref(),
            Some(source),
            "a whole-row drag must not drop the first or the last character"
        );
    }

    /// AC-2b/§3.3.1: a mouse release that stops on a character includes it,
    /// even when the pointer names that character's own column.
    #[test]
    fn a_mouse_end_includes_the_cluster_under_the_pointer() {
        let rows = vec![row("a", "one two three", RowBreak::Hard)];
        let mut state = CopyState::default();
        // Press on 'o' of "one", release on the last 'e' of "three".
        state.press(point(0, 0), 1);
        assert!(state.drag(point(0, 12)));
        let (lo, hi) = state.range(&rows).expect("range");
        assert_eq!(
            extract_text(&rows, &lo, &hi).as_deref(),
            Some("one two three"),
            "the character under the pointer is part of a mouse selection"
        );
    }

    /// A keyboard selection is not widened: `End` puts the focus on the row
    /// width, which already covers the row, and an exact cluster start must
    /// stay exclusive.
    #[test]
    fn a_keyboard_end_stays_exclusive() {
        let rows = vec![row("a", "one two", RowBreak::Hard)];
        let mut state = CopyState {
            mode: CopyMode::Keyboard,
            anchor: Some(point(0, 0)),
            focus: Some(point(0, 3)),
            ..CopyState::default()
        };
        let (lo, hi) = state.normalized(&rows).expect("range");
        assert_eq!(
            extract_text(&rows, &lo, &hi).as_deref(),
            Some("one"),
            "a keyboard end on the space start excludes the space"
        );
        state.focus = Some(point(0, 7));
        let (lo, hi) = state.normalized(&rows).expect("range");
        assert_eq!(extract_text(&rows, &lo, &hi).as_deref(), Some("one two"));
    }

    /// A mouse end inside a wide cluster keeps the whole cluster, and the
    /// pointer column advances to that cluster's end.
    #[test]
    fn a_mouse_end_inside_a_wide_cluster_includes_it_whole() {
        let rows = vec![row("a", "中x", RowBreak::Hard)];
        let mut state = CopyState::default();
        state.press(point(0, 0), 1);
        assert!(state.drag(point(0, 1)));
        let (lo, hi) = state.range(&rows).expect("range");
        assert_eq!((lo.column, hi.column), (0, 2));
        assert_eq!(extract_text(&rows, &lo, &hi).as_deref(), Some("中"));
    }

    /// A double-click word span already names exact cluster boundaries, so the
    /// mouse widening must not add the trailing space. `normalized` and
    /// `range` therefore agree here, which keeps the highlight and the copied
    /// text identical (AC-7).
    #[test]
    fn a_word_span_is_not_widened_by_the_mouse_end() {
        let rows = vec![row("a", "one two three", RowBreak::Hard)];
        let span = word_span(&rows, &point(0, 5)).expect("word");
        let mut state = CopyState::default();
        state.press(point(0, 5), 2);
        state.set_span(Some(span));

        let normalized = state.normalized(&rows).expect("range");
        let range = state.range(&rows).expect("range");
        assert_eq!(normalized, range, "a span boundary is already exact");
        assert_eq!(
            extract_text(&rows, &range.0, &range.1).as_deref(),
            Some("two"),
            "the trailing space is not part of the word"
        );
    }

    /// A drag out of a word span still widens its pointer end, so a
    /// drag out of a double-click keeps the character it stops on.
    #[test]
    fn a_drag_out_of_a_word_span_widens_its_pointer_end() {
        let rows = vec![row("a", "one two three", RowBreak::Hard)];
        let span = word_span(&rows, &point(0, 5)).expect("word");
        let mut state = CopyState::default();
        state.press(point(0, 5), 2);
        state.set_span(Some(span));
        assert!(state.drag(point(0, 12)));

        let (lo, hi) = state.range(&rows).expect("range");
        assert_eq!(
            extract_text(&rows, &lo, &hi).as_deref(),
            Some("two three"),
            "the character under the pointer joins the selection"
        );
    }

    #[test]
    fn a_line_span_over_a_tab_row_ends_at_the_sanitized_width() {
        let rows = vec![row("a", "a\tb", RowBreak::Hard)];
        let span = line_span(&rows, &point(0, 0)).expect("line");
        assert_eq!(span.hi.column, 5);
        assert_eq!(
            extract_text(&rows, &span.lo, &span.hi).as_deref(),
            Some("a   b")
        );
    }

    #[test]
    fn a_same_cell_drag_never_starts_a_selection() {
        let mut state = CopyState::default();
        state.press(point(0, 5), 1);
        assert!(!state.drag(point(0, 5)));
        assert!(!state.release());
        assert!(!state.has_selection());
    }

    #[test]
    fn a_drag_after_press_selects_from_the_pressed_cell() {
        let rows = vec![row("a", "one two", RowBreak::Hard)];
        let mut state = CopyState::default();
        state.press(point(0, 0), 1);
        assert!(state.drag(point(0, 3)));
        assert!(state.release());
        // AC-2b: releasing on the space after "one" includes it, because a
        // mouse end widens to the end of the cluster under the pointer.
        let (start, end) = state.range(&rows).expect("range");
        assert_eq!((start.column, end.column), (0, 4));
        assert_eq!(extract_text(&rows, &start, &end).as_deref(), Some("one "));
    }

    #[test]
    fn dragging_out_and_back_to_the_press_cell_collapses_to_a_click() {
        let mut state = CopyState::default();
        state.press(point(0, 1), 1);
        assert!(state.drag(point(0, 4)));
        assert!(state.has_selection());
        assert!(state.drag(point(0, 1)));
        assert!(!state.has_selection());
        assert!(!state.release());
    }

    #[test]
    fn a_reverse_drag_unions_with_the_word_span() {
        let rows = vec![row("a", "one two three", RowBreak::Hard)];
        let span = word_span(&rows, &point(0, 5)).expect("word");
        let mut state = CopyState::default();
        state.press(point(0, 5), 2);
        state.set_span(Some(span));

        assert!(state.drag(point(0, 0)));
        let start = state.anchor.clone().expect("start");
        let end = state.focus.clone().expect("end");
        assert_eq!(
            extract_text(&rows, &start, &end).as_deref(),
            Some("one two")
        );

        assert!(state.drag(point(0, 13)));
        let start = state.anchor.clone().expect("start");
        let end = state.focus.clone().expect("end");
        assert_eq!(
            extract_text(&rows, &start, &end).as_deref(),
            Some("two three")
        );
    }

    #[test]
    fn a_missing_node_is_not_an_empty_selection() {
        let rows = vec![row("a", "one two", RowBreak::Hard)];
        let mut state = CopyState::default();
        state.press(point(0, 0), 1);
        assert!(state.drag(point(0, 3)));
        assert!(state.normalized(&rows).is_some());

        let vanished = vec![row("b", "other", RowBreak::Hard)];
        assert!(state.normalized(&vanished).is_none());
    }

    #[test]
    fn a_stray_release_keeps_a_retained_selection_and_copies_nothing() {
        let mut state = CopyState::default();
        state.press(point(0, 0), 1);
        assert!(state.drag(point(0, 3)));
        assert!(state.release());
        // A failed copy leaves the selection in place; a later `Up` with no
        // press must not hand the same range to the clipboard again.
        assert!(state.has_selection());
        assert!(!state.release());
        assert!(state.has_selection());
    }

    #[test]
    fn autoscroll_ticks_toward_each_edge_and_pins_the_focus() {
        let rows: Vec<FrameRow> = (0..10)
            .map(|index| row("a", &format!("row {index}"), RowBreak::Hard))
            .collect();
        let area = Rect::new(0, 0, 40, 4);
        let mut state = CopyState {
            anchor: Some(point(5, 2)),
            focus: Some(point(6, 2)),
            ..CopyState::default()
        };

        let now = TokioInstant::now();
        state.set_autoscroll(Some(ScrollDirection::Down), now);
        assert_eq!(
            state.autoscroll_deadline(),
            Some(now + Duration::from_millis(50)),
            "the first nudge waits one interval after the immediate one"
        );

        let mut scroll = 6;
        assert!(state.tick_autoscroll(&rows, area, &mut scroll));
        assert_eq!(scroll, 5, "down walks toward the newest rows");
        // first = 10 - 4 - 5 = 1, so the bottom edge row is 4.
        assert_eq!(state.focus.as_ref().map(|p| p.row), Some(4));
        assert_eq!(state.focus.as_ref().map(|p| p.column), Some(2));
        assert!(state.autoscroll.is_some());

        let mut scroll = 2;
        state.set_autoscroll(Some(ScrollDirection::Up), TokioInstant::now());
        assert!(state.tick_autoscroll(&rows, area, &mut scroll));
        assert_eq!(scroll, 3, "up walks toward the oldest rows");
        // first = 10 - 4 - 3 = 3.
        assert_eq!(state.focus.as_ref().map(|p| p.row), Some(3));
        assert_eq!(state.focus.as_ref().map(|p| p.column), Some(2));
        assert!(state.autoscroll.is_some());
    }

    #[test]
    fn autoscroll_disarms_when_the_window_cannot_move() {
        let rows: Vec<FrameRow> = (0..3)
            .map(|index| row("a", &format!("row {index}"), RowBreak::Hard))
            .collect();
        let area = Rect::new(0, 0, 40, 4);
        let mut state = CopyState::default();
        let mut scroll = 0;

        // The newest window has nothing newer to show.
        state.set_autoscroll(Some(ScrollDirection::Down), TokioInstant::now());
        assert!(!state.tick_autoscroll(&rows, area, &mut scroll));
        assert_eq!(scroll, 0);
        assert!(state.autoscroll.is_none());

        // A transcript shorter than the window cannot scroll at all.
        state.set_autoscroll(Some(ScrollDirection::Up), TokioInstant::now());
        assert!(!state.tick_autoscroll(&rows, area, &mut scroll));
        assert_eq!(scroll, 0);
        assert!(state.autoscroll.is_none());
        assert!(state.autoscroll_deadline().is_none());
    }

    #[test]
    fn autoscroll_clamps_the_column_to_a_narrow_edge_row() {
        let rows = vec![
            row("a", "wide row text", RowBreak::Hard),
            row("a", "x", RowBreak::Hard),
        ];
        let area = Rect::new(0, 0, 40, 2);
        let mut state = CopyState {
            anchor: Some(point(0, 0)),
            focus: Some(point(0, 4)),
            autoscroll: Some(Autoscroll {
                direction: ScrollDirection::Down,
                next_at: TokioInstant::now(),
            }),
            ..CopyState::default()
        };
        let mut scroll = 1;
        assert!(state.tick_autoscroll(&rows, area, &mut scroll));
        assert_eq!(scroll, 0);
        assert_eq!(
            state.focus.as_ref().map(|p| (p.row, p.column)),
            Some((1, 1)),
            "the preserved column is clamped to the edge row width"
        );
    }
}
