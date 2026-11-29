//! The completion overlay (spec 61.5).
//!
//! This module owns the overlay's open predicate, the visible window, and the
//! row renderer. It has four sources: `rsia_command::completions` for the
//! command token at the start of the draft, `rsia_command::argument_completions`
//! for a static or `/help` first argument, the cached skill names for `/skill`,
//! and one shared file walk for `@`-mentions and `/attach`. Each is re-evaluated
//! from the draft, cursor, and cache on every read, so the command table and the
//! daemon's skill list stay the single sources of truth. Rows are
//! [`OverlayItem`] values: a command descriptor, a skill name, an argument
//! value, or a file path.

mod window;

use std::cell::Cell;

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph, Widget};
use rsia_command::CommandDescriptor;
use unicode_width::UnicodeWidthStr;

use crate::copy::CopyMode;
use crate::input::Editor;
use crate::layout::LayoutPlan;
use crate::state::TuiState;
use crate::view::list::{FOCUS_PREFIX, FOCUS_PREFIX_WIDTH, UNFOCUSED_PREFIX};
use crate::view::panel::position_indicator;
use crate::view::{clean_single_line, selection_style, truncate_display};

pub(crate) use window::{move_selection, page};

use window::{COMPLETION_ROWS, clamped_selection, window_start};

/// The gap between the name column and the description, or a right-aligned count.
const GAP: &str = "  ";

/// The number of columns [`GAP`] occupies.
const GAP_WIDTH: usize = 2;

/// Below this width the description is omitted entirely (L2).
const DESCRIPTION_MIN_WIDTH: u16 = 40;

/// The name column never grows past this many display columns.
const NAME_COLUMN_MAX: usize = 12;

/// The one-row empty state shown when `skills.list` returned nothing.
const EMPTY_SKILLS: &str = "no available skills";

/// `/attach`'s canonical name: the one command whose first argument is a file
/// path rather than a table or command-name value.
const ATTACH: &str = "attach";

/// `/effort`'s canonical name: its first argument completes from the effort
/// vocabulary shared with the picker (spec 60.20.1 §3.2).
const EFFORT: &str = "effort";

/// One row of the overlay: a slash-command, a skill name, a static argument
/// value, a file path, or an `/effort` level.
pub(crate) enum OverlayItem {
    Command(&'static CommandDescriptor),
    Skill(String),
    Choice(String),
    File(String),
    /// One `/effort` level. `current` marks the level the session runs now,
    /// the same marker the effort picker draws (spec 60.20.1 §3.5).
    Effort {
        level: String,
        current: bool,
    },
}

impl OverlayItem {
    /// The row's name column: `/name` for commands, the value for everything
    /// else.
    fn label(&self) -> String {
        match self {
            Self::Command(descriptor) => format!("/{}", descriptor.name),
            Self::Skill(value) | Self::Choice(value) | Self::File(value) => value.clone(),
            Self::Effort { level, .. } => level.clone(),
        }
    }

    /// The row's description; only commands and the current effort level have
    /// one.
    fn description(&self) -> Option<&'static str> {
        match self {
            Self::Command(descriptor) => Some(descriptor.description),
            Self::Effort { current: true, .. } => Some("[current]"),
            Self::Effort { current: false, .. }
            | Self::Skill(_)
            | Self::Choice(_)
            | Self::File(_) => None,
        }
    }
}

thread_local! {
    /// The terminal area of the last full frame: input-side predicates need it
    /// when no overlay frame has been drawn yet.
    static LAST_AREA: Cell<Option<Rect>> = const { Cell::new(None) };
    /// The overlay rect of the last full frame; `None` means it was not drawn.
    ///
    /// A status-only frame leaves this untouched: it repaints only the status
    /// rows, so the previous overlay is still on screen and still owns its
    /// cells.
    static LAST_RECT: Cell<Option<Rect>> = const { Cell::new(None) };
}

/// Records the frame's terminal area and forgets the previous overlay rect.
pub(crate) fn record_frame(area: Rect) {
    LAST_AREA.set(Some(area));
    LAST_RECT.set(None);
}

/// The overlay rect drawn by the last full frame, if any.
#[must_use]
pub fn last_completion_rect() -> Option<Rect> {
    LAST_RECT.get()
}

/// The visible window height on screen, for the input layer's page keys.
pub(crate) fn visible_height(view: &TuiState) -> usize {
    if let Some(rect) = LAST_RECT.get() {
        return usize::from(rect.height);
    }
    LAST_AREA.get().map_or(0, |area| {
        let plan = crate::layout::plan(area, view);
        row_count(view, &items(view), &plan)
    })
}

/// The end of the command token: the first space or tab, or the draft end.
#[must_use]
pub(crate) fn token_end(draft: &str) -> usize {
    draft.find([' ', '\t']).unwrap_or(draft.len())
}

/// The command token: the draft from byte 0 to [`token_end`].
#[must_use]
pub(crate) fn token(draft: &str) -> &str {
    &draft[..token_end(draft)]
}

/// Converts a character cursor into a byte offset, clamped to the draft end.
///
/// `rsia_command::completions` takes a byte offset; `TuiState.draft_cursor` is
/// a character offset (spec 60.3).
#[must_use]
pub(crate) fn byte_cursor(draft: &str, char_cursor: usize) -> usize {
    draft
        .char_indices()
        .nth(char_cursor)
        .map_or(draft.len(), |(byte, _)| byte)
}

/// The first `/skill` argument when the cursor sits inside it.
///
/// Skill completion only owns that one argument; a later argument or a
/// command-level position is ordinary command-token input.
fn skill_mode(view: &TuiState) -> Option<rsia_command::SkillParameter<'_>> {
    let cursor = byte_cursor(&view.draft, view.draft_cursor);
    let parameter = rsia_command::skill_parameter(&view.draft)?;
    (parameter.range.start..=parameter.range.end)
        .contains(&cursor)
        .then_some(parameter)
}

/// Whether skill mode should show its one-row empty state instead of closing.
fn empty_skills(view: &TuiState) -> bool {
    skill_mode(view).is_some() && view.skills_available && view.skills.is_empty()
}

/// The first argument of the draft's command when the cursor sits inside it.
fn command_argument(
    view: &TuiState,
) -> Option<(&'static CommandDescriptor, rsia_command::SkillParameter<'_>)> {
    rsia_command::command_argument(&view.draft, byte_cursor(&view.draft, view.draft_cursor))
}

/// The first `/effort` argument when the cursor sits inside it.
///
/// The candidates themselves are fetched by the interactive loop and stored in
/// [`CompletionState::effort`]; this only decides whether the argument stage
/// owns the overlay right now. It filters [`command_argument`], the same
/// command-and-cursor rule every other argument source reads, so the fetch and
/// the overlay can never disagree about when the stage is open.
pub(crate) fn effort_mode(view: &TuiState) -> Option<rsia_command::SkillParameter<'_>> {
    command_argument(view)
        .filter(|(row, _)| row.name == EFFORT)
        .map(|(_, parameter)| parameter)
}

/// The `/effort` argument rows, or `None` when this is not the effort stage.
///
/// An empty candidate list is a real answer (nothing fetched yet, or the
/// catalogue failed): it yields no rows, so the overlay stays closed and no
/// notice appears (spec 60.20.1 §3.3).
fn effort_rows(view: &TuiState, cursor: usize) -> Option<Vec<OverlayItem>> {
    effort_mode(view)?;
    let candidates = view.completion.effort.as_ref()?;
    Some(
        rsia_command::effort_completions(&view.draft, cursor, &candidates.levels)
            .into_iter()
            .map(|level| OverlayItem::Effort {
                current: candidates.current.as_deref() == Some(level.as_str()),
                level,
            })
            .collect(),
    )
}

/// Every visible row for the current draft and cursor, in list order.
#[must_use]
pub(crate) fn items(view: &TuiState) -> Vec<OverlayItem> {
    let cursor = byte_cursor(&view.draft, view.draft_cursor);
    if let Some(range) = mention_mode(&view.draft, cursor) {
        let partial = &view.draft[range.start + 1..range.end];
        return file_rows(partial);
    }
    if skill_mode(view).is_some() {
        return rsia_command::skill_completions(&view.draft, cursor, &view.skills)
            .into_iter()
            .map(OverlayItem::Skill)
            .collect();
    }
    if let Some(rows) = effort_rows(view, cursor) {
        drop_file_walk();
        return rows;
    }
    let names = rsia_command::argument_completions(&view.draft, cursor);
    if !names.is_empty() {
        // Leaving the file sources invalidates the walk.
        drop_file_walk();
        return names.into_iter().map(OverlayItem::Choice).collect();
    }
    if let Some((_, parameter)) = command_argument(view).filter(|(row, _)| row.name == ATTACH) {
        // Attach owns the first argument only; the walk stays cached while its
        // token is being edited (spec 70.3 §3 rule 5).
        return file_rows(parameter.token);
    }
    drop_file_walk();
    rsia_command::completions(&view.draft, cursor)
        .matches
        .into_iter()
        .map(OverlayItem::Command)
        .collect()
}

/// The `@path` token containing `cursor`, as a byte range that includes the
/// `@`. The `@` must start the draft or follow whitespace (spec 70.3 §3
/// rule 5); a draft that starts with `/` stays in command mode.
fn mention_mode(draft: &str, cursor: usize) -> Option<std::ops::Range<usize>> {
    if draft.starts_with('/') {
        return None;
    }
    let at = draft[..cursor].rfind('@')?;
    if at > 0 && !draft[..at].ends_with(char::is_whitespace) {
        return None;
    }
    let end = draft[at..]
        .find(char::is_whitespace)
        .map_or(draft.len(), |offset| at + offset);
    (cursor >= at && cursor <= end).then_some(at..end)
}

thread_local! {
    /// The file list walked when the current `@` token first appeared; a new
    /// mention re-walks so a session picks up new files (spec 70.3 §3 rule 5).
    static MENTION_FILES: std::cell::RefCell<Option<Vec<String>>> = const { std::cell::RefCell::new(None) };
}

/// Rows from the shared `@`/attach file walk, filtered by the typed prefix.
///
/// The rows are built inside the cache borrow, so a read never clones the whole
/// 200-path list (spec 70.3 §3 rule 5).
fn file_rows(partial: &str) -> Vec<OverlayItem> {
    MENTION_FILES.with(|cache| {
        let mut cache = cache.borrow_mut();
        let files = cache.get_or_insert_with(|| {
            let mut files = Vec::new();
            walk(std::path::Path::new("."), "", 1, &mut files);
            files
        });
        files
            .iter()
            .filter(|path| path.starts_with(partial))
            .map(|path| OverlayItem::File(path.clone()))
            .collect()
    })
}

/// Forgets the walked file list when the draft leaves the file sources.
fn drop_file_walk() {
    MENTION_FILES.with(|cache| cache.borrow_mut().take());
}

fn walk(dir: &std::path::Path, prefix: &str, depth: usize, out: &mut Vec<String>) {
    const MAX_FILES: usize = 200;
    const MAX_DEPTH: usize = 4;
    const SKIP_DIRS: [&str; 4] = ["node_modules", "target", "dist", "build"];
    if out.len() >= MAX_FILES || depth > MAX_DEPTH {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = entries.filter_map(Result::ok).collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if name.starts_with('.') || SKIP_DIRS.contains(&name) {
            continue;
        }
        let rel = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            walk(&entry.path(), &rel, depth + 1, out);
        } else if out.len() < MAX_FILES {
            out.push(rel);
        }
    }
}

/// The bottom row of the overlay: the composer status row, or the editor.
fn composer_anchor(plan: &LayoutPlan) -> u16 {
    plan.composer_status.map_or(plan.editor.y, |rect| rect.y)
}

/// The rows between the top bar and the anchor.
fn available_rows(plan: &LayoutPlan, anchor: u16) -> usize {
    let top = plan.top_bar.y.saturating_add(plan.top_bar.height);
    usize::from(anchor.saturating_sub(top))
}

/// The visible window height for a list of `len` matches.
fn window_height(len: usize, plan: &LayoutPlan) -> usize {
    let anchor = composer_anchor(plan);
    len.min(COMPLETION_ROWS).min(available_rows(plan, anchor))
}

/// The row count, including the one-row skill empty state.
fn row_count(view: &TuiState, found: &[OverlayItem], plan: &LayoutPlan) -> usize {
    if found.is_empty() {
        let available = available_rows(plan, composer_anchor(plan));
        return usize::from(empty_skills(view) && !plan.too_small && available > 0);
    }
    window_height(found.len(), plan)
}

/// The plan-independent part of the open predicate.
///
/// Input calls this before any layout work, so ordinary typing never pays for
/// a `LayoutPlan` or a completion table scan.
fn request_allows(view: &TuiState) -> bool {
    if let Some(parameter) = skill_mode(view) {
        return view.skills_available && token_allows(view, parameter.token);
    }
    if let Some((_, parameter)) = command_argument(view) {
        return token_allows(view, parameter.token);
    }
    let cursor = byte_cursor(&view.draft, view.draft_cursor);
    if let Some(range) = mention_mode(&view.draft, cursor) {
        return token_allows(view, &view.draft[range]);
    }
    view.draft.starts_with('/') && token_allows(view, token(&view.draft))
}

/// Whether the overlay may open for a suppression key: no modal, copy mode, or
/// replay in the way, and the key has not been dismissed.
fn token_allows(view: &TuiState, key: &str) -> bool {
    !view.modal_open()
        && view.copy.mode != CopyMode::Keyboard
        && !view.replay_active
        && view.completion.suppressed.as_deref() != Some(key)
}

/// The layout-dependent part of the open predicate.
///
/// `found` is the caller's already-evaluated match list, so one frame never
/// scans the table twice. [`request_allows`] is the caller's job.
fn open_with(view: &TuiState, plan: &LayoutPlan, found: &[OverlayItem]) -> bool {
    if plan.too_small {
        return false;
    }
    let anchor = composer_anchor(plan);
    if available_rows(plan, anchor) == 0 {
        return false;
    }
    if mention_mode(&view.draft, byte_cursor(&view.draft, view.draft_cursor)).is_some() {
        return !found.is_empty();
    }
    if skill_mode(view).is_some() {
        return !found.is_empty() || empty_skills(view);
    }
    if command_argument(view).is_some() {
        // Static, help, and attach rows never show an empty state; an exact
        // match or a missing prefix simply closes the overlay.
        return !found.is_empty();
    }
    if found.is_empty() {
        return false;
    }
    if found.len() == 1 && token(&view.draft) == found[0].label() {
        return false;
    }
    true
}

/// The open predicate for an area, with the plan and matches still to compute.
fn is_open_unchecked(view: &TuiState, area: Rect) -> bool {
    let plan = crate::layout::plan(area, view);
    open_with(view, &plan, &items(view))
}

/// Whether the overlay is open in `area` (spec 61.5 §3.2).
#[must_use]
pub(crate) fn is_open(view: &TuiState, area: Rect) -> bool {
    request_allows(view) && is_open_unchecked(view, area)
}

/// Whether the input layer should treat the overlay as open.
///
/// It needs the last frame's terminal area because the loop holds no size of
/// its own; before the first frame nothing can be open.
#[must_use]
pub(crate) fn is_open_for_input(view: &TuiState) -> bool {
    LAST_AREA.get().is_some_and(|area| is_open(view, area))
}

/// The overlay rectangle in `area`, or `None` when it is closed.
///
/// Exposed for integration tests; production renders through [`render`].
#[must_use]
pub fn overlay_rect(view: &TuiState, area: Rect) -> Option<Rect> {
    if !request_allows(view) {
        return None;
    }
    let plan = crate::layout::plan(area, view);
    let found = items(view);
    overlay_rect_with(view, &plan, area, &found)
}

/// Builds the rect from an already-evaluated plan and match list.
///
/// `found` avoids a second table scan in the render path; [`open_with`] owns
/// the open rules.
fn overlay_rect_with(
    view: &TuiState,
    plan: &LayoutPlan,
    area: Rect,
    found: &[OverlayItem],
) -> Option<Rect> {
    if !open_with(view, plan, found) {
        return None;
    }
    let height = u16::try_from(row_count(view, found, plan))
        .expect("the overlay height is at most COMPLETION_ROWS");
    if height == 0 {
        return None;
    }
    let anchor = composer_anchor(plan);
    Some(Rect::new(
        area.x,
        anchor.saturating_sub(height),
        area.width,
        height,
    ))
}

/// Replaces the argument token with `value`, appending one space when no
/// separator already follows it. Returns false when the range no longer fits
/// the editor text, which mirrors the draft.
fn replace_argument(
    editor: &mut Editor,
    parameter: &rsia_command::SkillParameter<'_>,
    value: &str,
) -> bool {
    if editor.text().get(parameter.range.clone()).is_none() {
        return false;
    }
    let followed_by_separator = editor.text()[parameter.range.end..].starts_with([' ', '\t']);
    let replacement = if followed_by_separator {
        value.to_string()
    } else {
        format!("{value} ")
    };
    editor.replace_range(parameter.range.clone(), &replacement);
    true
}

/// Accepts the highlighted match (spec 61.5 §3.5).
///
/// Replaces the command token and returns the new token, which the caller uses
/// as the suppression key after `Running::sync_draft` has mirrored the editor.
/// Returns `None` when the replacement would not change the token, so the
/// caller can fall through to the normal submit/complete path.
pub(crate) fn accept(view: &TuiState, editor: &mut Editor) -> Option<String> {
    let found = items(view);
    let len = found.len();
    if len == 0 {
        return None;
    }
    let selected = clamped_selection(&view.completion, len);
    if let Some(range) = mention_mode(editor.text(), byte_cursor(editor.text(), view.draft_cursor))
    {
        let OverlayItem::File(path) = found.get(selected)? else {
            return None;
        };
        editor.replace_range(range, &format!("@{path} "));
        drop_file_walk();
        return Some(path.clone());
    }
    if let Some(parameter) = skill_mode(view) {
        if !view.skills_available {
            return None;
        }
        let OverlayItem::Skill(name) = found.get(selected)? else {
            return None;
        };
        if !replace_argument(editor, &parameter, name) {
            return None;
        }
        return Some(name.clone());
    }
    if let Some((descriptor, parameter)) = command_argument(view) {
        if descriptor.name == EFFORT {
            let OverlayItem::Effort { level, .. } = found.get(selected)? else {
                return None;
            };
            if !replace_argument(editor, &parameter, level) {
                return None;
            }
            return Some(level.clone());
        }
        let value = match found.get(selected)? {
            OverlayItem::File(value) | OverlayItem::Choice(value) => value.clone(),
            OverlayItem::Skill(_) | OverlayItem::Command(_) | OverlayItem::Effort { .. } => {
                return None;
            }
        };
        if !replace_argument(editor, &parameter, &value) {
            return None;
        }
        if descriptor.name == ATTACH {
            drop_file_walk();
        }
        return Some(value);
    }
    let OverlayItem::Command(descriptor) = found.get(selected)? else {
        return None;
    };
    let end = token_end(editor.text());
    let old_token = token(editor.text());
    let followed_by_separator = editor.text()[end..].starts_with([' ', '\t']);
    let text = rsia_command::completion_replacement(descriptor, followed_by_separator);
    if token(&text) == old_token {
        return None;
    }
    editor.replace_range(0..end, &text);
    Some(token(&text).to_string())
}

/// Dismisses the overlay for the current command token, keeping the draft.
pub(crate) fn dismiss(view: &mut TuiState) {
    let suppressed = match skill_mode(view) {
        Some(parameter) => parameter.token.to_string(),
        None => match command_argument(view) {
            Some((_, parameter)) => parameter.token.to_string(),
            None => token(&view.draft).to_string(),
        },
    };
    view.completion.suppressed = Some(suppressed);
}

/// The parts of one row after the L0–L3 width degradation.
struct RowParts {
    name: String,
    description: Option<String>,
    count: Option<String>,
}

/// The visible rows, for the unit tests that pin the width ladder.
#[cfg(test)]
#[must_use]
fn overlay_lines(view: &TuiState, width: u16, height: usize) -> Vec<Line<'static>> {
    lines_with(view, &items(view), width, height)
}

/// The visible rows: the window slice plus the `n/m` count.
///
/// `found` is the caller's already-evaluated match list.
fn lines_with(
    view: &TuiState,
    found: &[OverlayItem],
    width: u16,
    height: usize,
) -> Vec<Line<'static>> {
    if width == 0 || height == 0 {
        return Vec::new();
    }
    if found.is_empty() {
        if !empty_skills(view) {
            return Vec::new();
        }
        return vec![Line::from(Span::styled(
            EMPTY_SKILLS,
            Style::default().add_modifier(Modifier::DIM),
        ))];
    }
    let start = window_start(&view.completion, found.len(), height);
    let end = start.saturating_add(height).min(found.len());
    let visible = &found[start..end];
    let name_col = visible
        .iter()
        .map(|item| item.label().width())
        .max()
        .unwrap_or(0)
        .min(NAME_COLUMN_MAX);
    let highlighted = clamped_selection(&view.completion, found.len());
    let count_last = found.len() > height;
    visible
        .iter()
        .enumerate()
        .map(|(offset, item)| {
            let count = (count_last && offset + 1 == visible.len())
                .then(|| position_indicator(highlighted, found.len()));
            row(
                start + offset == highlighted,
                item,
                count.as_deref(),
                name_col,
                width,
            )
        })
        .collect()
}

/// Builds one row, degrading description then count then name (spec 61.5 §4.4).
fn row(
    selected: bool,
    item: &OverlayItem,
    count: Option<&str>,
    name_col: usize,
    width: u16,
) -> Line<'static> {
    let width = usize::from(width);
    if width == 0 {
        return Line::default();
    }
    if width < FOCUS_PREFIX_WIDTH {
        return Line::from(truncate_display(
            FOCUS_PREFIX.trim_end(),
            u16::try_from(width).expect("the width came from a u16"),
        ));
    }
    row_line(selected, row_parts(item, count, name_col, width), width)
}

/// Applies the L0–L3 width degradation; no styling, so it stays testable.
fn row_parts(item: &OverlayItem, count: Option<&str>, name_col: usize, width: usize) -> RowParts {
    let name = item.label();
    let mut final_name = if name.width() < name_col {
        format!("{name}{}", " ".repeat(name_col - name.width()))
    } else {
        name.clone()
    };
    let count_width = count.map_or(0, |text| GAP_WIDTH + text.width());
    let description = item
        .description()
        .map_or_else(String::new, clean_single_line);
    let final_desc = fit_description(&description, final_name.width(), count_width, width);
    let mut final_count = count.map(str::to_string);

    // L2: with the description gone, drop the count next.
    if final_desc.is_none()
        && final_count.is_some()
        && FOCUS_PREFIX_WIDTH + final_name.width() + count_width > width
    {
        final_count = None;
    }
    // L3: the name itself no longer fits; nothing else can be dropped.
    if FOCUS_PREFIX_WIDTH + final_name.width() > width {
        let available = width.saturating_sub(FOCUS_PREFIX_WIDTH);
        final_name = truncate_display(
            &name,
            u16::try_from(available).expect("the available width is bounded by the terminal width"),
        );
        final_count = None;
    }

    RowParts {
        name: final_name,
        description: final_desc,
        count: final_count,
    }
}

/// Fits the description beside the name and count, truncating it first.
///
/// `None` means the description is omitted: below 40 columns, empty, or no
/// room left after the marker and the name.
fn fit_description(
    description: &str,
    name_width: usize,
    count_width: usize,
    width: usize,
) -> Option<String> {
    if width < usize::from(DESCRIPTION_MIN_WIDTH) || description.is_empty() {
        return None;
    }
    let base = FOCUS_PREFIX_WIDTH + name_width + GAP_WIDTH;
    if count_width + base + description.width() <= width {
        return Some(description.to_string());
    }
    let available = width.saturating_sub(count_width + base);
    if available == 0 {
        return None;
    }
    let truncated = truncate_display(
        description,
        u16::try_from(available).expect("the available width is bounded by the terminal width"),
    );
    (count_width + base + truncated.width() <= width).then_some(truncated)
}

/// Styles one degraded row and right-aligns its count.
fn row_line(selected: bool, parts: RowParts, width: usize) -> Line<'static> {
    let name_style = selection_style();
    let mut spans = Vec::new();
    if selected {
        spans.push(Span::styled(FOCUS_PREFIX, name_style));
        spans.push(Span::styled(parts.name, name_style));
    } else {
        spans.push(Span::raw(UNFOCUSED_PREFIX));
        spans.push(Span::raw(parts.name));
    }
    if let Some(description) = parts.description {
        spans.push(Span::raw(GAP));
        spans.push(Span::styled(
            description,
            Style::default().add_modifier(Modifier::DIM),
        ));
    }
    if let Some(count) = parts.count {
        let used: usize = spans.iter().map(|span| span.content.width()).sum();
        let count = format!("{GAP}{count}");
        let pad = width.saturating_sub(used + count.width());
        if pad > 0 {
            spans.push(Span::raw(" ".repeat(pad)));
        }
        spans.push(Span::styled(
            count,
            Style::default().add_modifier(Modifier::DIM),
        ));
    }
    Line::from(spans)
}

/// Draws the overlay into `buffer`, clearing every cell of its rect first.
///
/// The match list is evaluated once for both the rect and the rows; a
/// status-only frame never calls this.
pub(crate) fn render(view: &TuiState, plan: &LayoutPlan, area: Rect, buffer: &mut Buffer) {
    if !request_allows(view) {
        return;
    }
    let found = items(view);
    let Some(rect) = overlay_rect_with(view, plan, area, &found) else {
        return;
    };
    let lines = lines_with(view, &found, rect.width, usize::from(rect.height));
    Clear.render(rect, buffer);
    buffer.set_style(rect, crate::view::overlay_bg());
    Paragraph::new(lines).render(rect, buffer);
    LAST_RECT.set(Some(rect));
}

#[cfg(test)]
mod tests;
