//! The panel primitives shared by the session picker and every info panel
//! (spec 60.18).
//!
//! A panel has one title rule, one height cap, one scroll window, one `n/m`
//! position indicator, and one hint line. The session picker and the info
//! panels draw from these helpers instead of growing their own geometry. The
//! approval modal and the completion overlay share only the focus-row
//! vocabulary and the `n/m` indicator; their shape and lifecycle are separate
//! contracts.

use ratatui::style::Style;
use ratatui::text::Line;
use rsia_keymap::{ActionId, Binding, DEFAULT_BINDINGS, primary_chord};
use rsia_protocol::{WorkspaceTrust, WorkspaceWriteAuthorizationView};
use unicode_width::UnicodeWidthStr;

use crate::theme::theme;
use crate::view::{focus_row, todo, truncate_display};

/// The opaque background shared by every overlay: the unified panels, the
/// session picker, the model picker, and the completion overlay (spec 60.18
/// §3.1). It paints the overlay token pair so the panel reads independently of
/// the terminal background; the approval modal keeps its frozen 60.16 visuals.
#[must_use]
pub fn overlay_bg() -> Style {
    let palette = theme();
    Style::default()
        .bg(palette.overlay_bg)
        .fg(palette.overlay_fg)
}

/// What the panel's keys do, and therefore which hints it shows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PanelMode {
    /// A read-only panel: up/down scroll, Esc closes.
    #[default]
    Info,
    /// A selectable panel: up/down move, Enter accepts, Esc closes.
    Picker,
}

/// The title rule: `--- <title> ` padded with `-` to exactly `width` columns.
///
/// The title is truncated, never wrapped, and a wide character is never split.
/// Below four columns there is no room for a title, so the rule degrades to
/// the prefix alone.
#[must_use]
pub fn title_rule(title: &str, width: u16) -> Line<'static> {
    if width == 0 {
        return Line::from("");
    }
    if width < 4 {
        return Line::from(truncate_display("---", width));
    }
    if width == 4 {
        return Line::from("--- ");
    }
    let budget = width.saturating_sub(5);
    let title = truncate_display(title, budget);
    let mut rule = format!("--- {title} ");
    let used = rule.width();
    if used < usize::from(width) {
        rule.push_str(&"-".repeat(usize::from(width) - used));
    }
    Line::from(rule)
}

/// The tallest a panel may be: 60% of the terminal height, rounded down.
#[must_use]
pub fn max_panel_height(terminal_height: u16) -> u16 {
    u16::try_from((u32::from(terminal_height) * 3) / 5).unwrap_or(u16::MAX)
}

/// The window start that keeps `anchor` visible inside `visible` rows.
///
/// The window only moves when the anchor leaves it, so scrolling stays stable.
/// `visible == 0` or an empty list has no window.
#[must_use]
pub fn ensure_visible(window_start: usize, anchor: usize, total: usize, visible: usize) -> usize {
    if visible == 0 || total == 0 {
        return 0;
    }
    let anchor = anchor.min(total - 1);
    let mut start = window_start;
    if anchor >= start.saturating_add(visible) {
        start = anchor + 1 - visible;
    } else if anchor < start {
        start = anchor;
    }
    start.min(total.saturating_sub(visible))
}

/// The one-based `n/m` position indicator.
#[must_use]
pub fn position_indicator(index: usize, total: usize) -> String {
    format!("{}/{total}", index.saturating_add(1))
}

/// The hint line for `mode`, naming the chords dispatch will resolve.
///
/// Each chord comes from `bindings`, falling back to [`DEFAULT_BINDINGS`] so a
/// partial table never prints an empty key.
#[must_use]
pub fn hint(bindings: &[Binding], mode: PanelMode) -> String {
    let chord = |action| {
        primary_chord(bindings, action)
            .or_else(|| primary_chord(DEFAULT_BINDINGS, action))
            .map_or_else(String::new, |chord| chord.canonical())
    };
    let prev = chord(ActionId::PickerPrev);
    let next = chord(ActionId::PickerNext);
    let cancel = chord(ActionId::PickerCancel);
    match mode {
        PanelMode::Info => format!("{prev}/{next} scroll · {cancel} close"),
        PanelMode::Picker => {
            let accept = chord(ActionId::PickerAccept);
            format!("{prev}/{next} move · {accept} select · {cancel} close")
        }
    }
}

/// The content kinds a unified panel can show (spec 60.18).
///
/// The kind decides the body: [`PanelKind::Todos`] derives its title and rows
/// from `UiFacts.todo` on every frame, [`PanelKind::Trust`] renders its stored
/// choices with the focus marker, and every other kind renders its stored lines
/// truncated to the panel width without wrapping.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PanelKind {
    #[default]
    Help,
    HelpCommand,
    Status,
    Config,
    Todos,
    /// The workspace trust picker: two choices, automatic context only.
    Trust,
    /// The workspace write authorization picker: session, workspace, or revoke.
    WriteAuth,
}

/// The three workspace write authorization choices, in panel order.
///
/// Movement is capped at the first and last choice; there is no hidden
/// "allow everything" choice (spec 250 §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteAuthChoice {
    /// Authorize writes for this session only.
    AllowSession,
    /// Authorize writes for this workspace for seven days.
    AllowWorkspace,
    /// Revoke the current workspace grant.
    Revoke,
}

impl WriteAuthChoice {
    /// The three choices in display order.
    const ALL: [Self; 3] = [Self::AllowSession, Self::AllowWorkspace, Self::Revoke];

    /// The row index of this choice.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::AllowSession => 0,
            Self::AllowWorkspace => 1,
            Self::Revoke => 2,
        }
    }

    /// The choice at `index`, clamped to the last row.
    #[must_use]
    fn from_index(index: usize) -> Self {
        Self::ALL[index.min(Self::ALL.len() - 1)]
    }

    /// The next choice, capped at [`Self::Revoke`].
    #[must_use]
    pub fn next(self) -> Self {
        Self::from_index(self.index() + 1)
    }

    /// The previous choice, capped at [`Self::AllowSession`].
    #[must_use]
    pub fn previous(self) -> Self {
        Self::from_index(self.index().saturating_sub(1))
    }
}

/// The two fixed explanations every write authorization panel shows.
pub const WRITE_AUTH_DISCLAIMERS: [&str; 2] = [
    "this does not trust project instructions or skills",
    "this does not open writes outside the workspace, network, credentials, or danger",
];

/// One panel's content, handed to [`PanelState::open`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PanelContent {
    kind: PanelKind,
    title: String,
    lines: Vec<String>,
    /// The trust state a [`PanelKind::Trust`] panel picks from.
    trust: Option<WorkspaceTrust>,
    /// The status a [`PanelKind::WriteAuth`] panel shows.
    write_auth: Option<WorkspaceWriteAuthorizationView>,
}

impl PanelContent {
    /// A read-only panel body with `title` and `lines`.
    #[must_use]
    pub fn info(kind: PanelKind, title: impl Into<String>, lines: Vec<String>) -> Self {
        Self {
            kind,
            title: title.into(),
            lines,
            trust: None,
            write_auth: None,
        }
    }

    /// The workspace trust picker for `workspace` starting at `current`.
    ///
    /// The first choice keeps the current state, so the default selection
    /// changes nothing. The second choice is the opposite state.
    #[must_use]
    pub fn trust(workspace: &str, current: WorkspaceTrust) -> Self {
        let (keep, change) = match current {
            WorkspaceTrust::Untrusted => ("keep untrusted", "trust this workspace"),
            WorkspaceTrust::Trusted => ("keep trusted", "untrust this workspace"),
        };
        Self {
            kind: PanelKind::Trust,
            title: format!("workspace trust · {workspace} · {}", current.as_str()),
            lines: vec![keep.to_string(), change.to_string()],
            trust: Some(current),
            write_auth: None,
        }
    }

    /// The workspace write authorization picker for `workspace`.
    ///
    /// The body is exactly the three choices; the status outcome is in the
    /// title, and any reason is rendered separately with the fixed
    /// disclaimers.
    #[must_use]
    pub fn write_auth(workspace: &str, status: &WorkspaceWriteAuthorizationView) -> Self {
        Self {
            kind: PanelKind::WriteAuth,
            title: format!("workspace write · {workspace} · {}", status.workspace_write),
            lines: vec![
                "allow this session".to_string(),
                "allow this workspace for 7 days".to_string(),
                "revoke".to_string(),
            ],
            trust: None,
            write_auth: Some(status.clone()),
        }
    }
}

/// The open info or trust panel and its window.
///
/// `scroll` is the first visible content row for an info panel. The trust
/// picker keeps its highlighted choice in [`Self::trust_selection`] instead:
/// the selection is not a scroll offset. Reopening the same info kind with the
/// same title keeps `scroll`; any other open resets it. The session picker
/// keeps its own window on [`SessionPickerState`](crate::view::SessionPickerState).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PanelState {
    pub open: bool,
    pub kind: PanelKind,
    pub title: String,
    pub scroll: usize,
    pub lines: Vec<String>,
    /// The current trust state when the open panel is [`PanelKind::Trust`].
    pub trust: Option<WorkspaceTrust>,
    /// The highlighted trust choice: `0` keeps the current state, `1` changes
    /// it. It is separate from `scroll`, which only moves an info panel.
    pub trust_selection: usize,
    /// The source status when the open panel is [`PanelKind::WriteAuth`].
    pub write_auth_status: Option<WorkspaceWriteAuthorizationView>,
    /// The highlighted write authorization choice.
    pub write_auth_choice: Option<WriteAuthChoice>,
}

impl PanelState {
    /// Opens `content`, resetting the scroll window when the panel was closed
    /// or the kind or title changed. The trust picker always starts on its
    /// first choice, which keeps the current state.
    pub fn open(&mut self, content: PanelContent) {
        if content.kind == PanelKind::Trust
            || content.kind == PanelKind::WriteAuth
            || !self.open
            || self.kind != content.kind
            || self.title != content.title
        {
            self.scroll = 0;
        }
        if content.kind == PanelKind::Trust {
            self.trust_selection = 0;
        }
        if content.kind == PanelKind::WriteAuth {
            self.write_auth_choice = Some(WriteAuthChoice::AllowSession);
        }
        self.trust = match content.kind {
            PanelKind::Trust => content.trust,
            _ => None,
        };
        self.write_auth_status = match content.kind {
            PanelKind::WriteAuth => content.write_auth,
            _ => None,
        };
        self.open = true;
        self.kind = content.kind;
        self.title = content.title;
        self.lines = content.lines;
    }

    /// Closes the panel. The scroll window is kept until the next open resets
    /// it; a closed panel renders nothing.
    pub fn close(&mut self) {
        self.open = false;
        self.trust = None;
        self.trust_selection = 0;
        self.write_auth_status = None;
        self.write_auth_choice = None;
    }

    /// Whether the open panel is the workspace trust picker.
    ///
    /// Every render, key, and command path asks this instead of comparing
    /// [`PanelKind::Trust`] or inspecting `trust` directly.
    #[must_use]
    pub fn is_trust(&self) -> bool {
        self.open && self.trust.is_some()
    }

    /// Whether the open panel is the workspace write authorization picker.
    #[must_use]
    pub fn is_write_auth(&self) -> bool {
        self.open && self.write_auth_status.is_some()
    }

    /// Moves the trust selection to the next choice, capped at the last one.
    ///
    /// It only moves while a trust panel is open.
    pub fn trust_next(&mut self) {
        if self.trust.is_some() {
            let last = self.lines.len().saturating_sub(1);
            self.trust_selection = self.trust_selection.saturating_add(1).min(last);
        }
    }

    /// Moves the trust selection to the previous choice, stopping at the first.
    ///
    /// It only moves while a trust panel is open.
    pub fn trust_previous(&mut self) {
        if self.trust.is_some() {
            self.trust_selection = self.trust_selection.saturating_sub(1);
        }
    }

    /// Moves the write authorization selection to the next choice, capped.
    pub fn write_auth_next(&mut self) {
        if let Some(choice) = self.write_auth_choice {
            self.write_auth_choice = Some(choice.next());
        }
    }

    /// Moves the write authorization selection to the previous choice, capped.
    pub fn write_auth_previous(&mut self) {
        if let Some(choice) = self.write_auth_choice {
            self.write_auth_choice = Some(choice.previous());
        }
    }

    /// Moves the scroll position by `delta`, clamped to the visible window.
    ///
    /// The last window starts at `total - visible`, so the end stop never
    /// scrolls past the final row. A `visible` of zero or a list shorter than
    /// the window keeps `scroll` at zero.
    pub fn scroll_by(&mut self, delta: isize, total: usize, visible: usize) {
        if visible == 0 {
            return;
        }
        let max = total.saturating_sub(visible);
        let next = if delta.is_negative() {
            self.scroll.saturating_sub(delta.unsigned_abs())
        } else {
            self.scroll.saturating_add(delta.unsigned_abs())
        };
        self.scroll = next.min(max);
    }
}

/// The content height a panel needs, in rows.
const MIN_CONTENT_ROWS: u16 = 3;

thread_local! {
    /// The content area height recorded by the last `render_buffer` frame.
    static CONTENT_HEIGHT: std::cell::Cell<u16> = const { std::cell::Cell::new(u16::MAX) };
    /// The terminal height recorded by the last `render_buffer` frame.
    static TERMINAL_HEIGHT: std::cell::Cell<u16> = const { std::cell::Cell::new(u16::MAX) };
    /// The content rows the panel actually showed in the last frame.
    static VISIBLE_ROWS: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Records the content area height of the frame being drawn.
pub fn record_content_height(height: u16) {
    CONTENT_HEIGHT.with(|cell| cell.set(height));
}

/// Records the terminal height of the frame being drawn.
///
/// The height cap is a fraction of the terminal, so a panel that must fit a
/// fixed body can only be measured against both values.
pub fn record_terminal_height(height: u16) {
    TERMINAL_HEIGHT.with(|cell| cell.set(height));
}

/// Whether the content area can hold a panel at all.
#[must_use]
pub fn can_open() -> bool {
    CONTENT_HEIGHT.with(std::cell::Cell::get) >= MIN_CONTENT_ROWS
}

/// Whether a panel with `notes` fixed explanation rows can show a full
/// [`MIN_CONTENT_ROWS`] body without clipping it.
///
/// The height cap is applied first, exactly as [`render`] does, so a short
/// terminal refuses the panel instead of dropping body rows behind the notes.
#[must_use]
pub fn can_open_with_notes(notes: usize) -> bool {
    if !can_open() {
        return false;
    }
    let content = CONTENT_HEIGHT.with(std::cell::Cell::get);
    let terminal = TERMINAL_HEIGHT.with(std::cell::Cell::get);
    let max_height = max_panel_height(terminal).min(content);
    let notes = u16::try_from(notes).unwrap_or(u16::MAX);
    let chrome = MIN_CONTENT_ROWS.saturating_add(2); // title and hint rows
    max_height >= chrome.saturating_add(notes)
}

/// Records how many content rows the panel showed, or `None` when it was not
/// drawn.
pub(crate) fn record_viewport(rows: Option<usize>) {
    VISIBLE_ROWS.with(|cell| cell.set(rows));
}

/// The last recorded panel content height, for key scrolling.
#[must_use]
pub(crate) fn last_visible_rows() -> Option<usize> {
    VISIBLE_ROWS.with(std::cell::Cell::get)
}

/// Everything [`render`] needs for one frame.
pub struct PanelSpec<'a> {
    pub title: &'a str,
    pub rows: &'a [Line<'static>],
    pub mode: PanelMode,
    /// Info mode: the first visible row. Picker mode: the selected row.
    pub anchor: usize,
    pub window_start: usize,
    /// The `m` in `n/m`; it may exceed `rows.len()` when a trailing row is
    /// pinned below the window.
    pub counter_total: usize,
    pub width: u16,
    pub terminal_height: u16,
    pub available_height: u16,
    pub hint: &'a str,
    /// A row pinned below the content window, such as the picker's
    /// load-more marker. It always stays visible and costs one content row.
    pub trailing: Option<Line<'static>>,
    /// Fixed explanation rows between the content and the hint.
    pub notes: &'a [String],
}

/// The lines one frame draws, plus the content rows they exposed.
pub struct PanelRender {
    pub lines: Vec<Line<'static>>,
    pub visible_rows: usize,
}

/// Lays out one panel frame: title rule, content window, hint row.
///
/// Returns `None` when the width is zero or the content area is too short for
/// the title and hint rows. A panel never exceeds 60% of the terminal height or
/// the content area, whichever is smaller.
#[must_use]
pub fn render(spec: PanelSpec<'_>) -> Option<PanelRender> {
    if spec.width == 0 || spec.available_height < MIN_CONTENT_ROWS {
        return None;
    }
    let max_height = max_panel_height(spec.terminal_height).min(spec.available_height);
    if max_height < MIN_CONTENT_ROWS {
        return None;
    }
    // Never spend the three-row body budget on notes: a resize while the panel
    // is open drops notes before it hides a choice.
    let note_capacity = usize::from(max_height.saturating_sub(2 + MIN_CONTENT_ROWS));
    let notes = &spec.notes[..spec.notes.len().min(note_capacity)];
    let capacity = usize::from(max_height - 2).saturating_sub(notes.len());
    let content_capacity = capacity.saturating_sub(usize::from(spec.trailing.is_some()));
    let visible = spec.rows.len().min(content_capacity);
    let start = match spec.mode {
        PanelMode::Picker => {
            ensure_visible(spec.window_start, spec.anchor, spec.rows.len(), visible)
        }
        PanelMode::Info => spec.anchor.min(spec.rows.len().saturating_sub(visible)),
    };
    let position = (spec.counter_total > visible && spec.counter_total > 0).then(|| {
        position_indicator(
            if spec.mode == PanelMode::Picker {
                spec.anchor
            } else {
                start
            },
            spec.counter_total,
        )
    });
    let mut lines = Vec::with_capacity(visible + 3);
    lines.push(title_rule(spec.title, spec.width));
    lines.extend(spec.rows[start..start + visible].iter().cloned());
    if let Some(trailing) = spec.trailing {
        lines.push(trailing);
    }
    lines.extend(
        notes
            .iter()
            .map(|note| Line::from(truncate_display(note, spec.width))),
    );
    lines.push(hint_with_position(
        spec.hint,
        position.as_deref(),
        spec.width,
    ));
    Some(PanelRender {
        lines,
        visible_rows: visible,
    })
}

/// The hint row, with the `n/m` position right-aligned and one space before it.
fn hint_with_position(hint: &str, position: Option<&str>, width: u16) -> Line<'static> {
    if width == 0 {
        return Line::from("");
    }
    let Some(position) = position else {
        return Line::from(truncate_display(hint, width));
    };
    let position_width = position.width();
    if usize::from(width) <= position_width {
        return Line::from(truncate_display(position, width));
    }
    let budget = usize::from(width) - position_width - 1;
    let budget = u16::try_from(budget).unwrap_or(u16::MAX);
    let hint = truncate_display(hint, budget);
    let padding = usize::from(width).saturating_sub(hint.width() + position_width);
    Line::from(format!("{hint}{}{position}", " ".repeat(padding)))
}

/// One panel body resolved for the current view.
pub struct PanelBody {
    pub title: String,
    pub rows: Vec<Line<'static>>,
    pub counter_total: usize,
}

/// Builds the panel body for `view` at `width`.
///
/// The todo panel derives its rows from `UiFacts.todo`; the trust picker draws
/// its two stored choices with the focus marker; every other kind truncates its
/// stored lines to the width without wrapping.
#[must_use]
pub fn body(view: &crate::TuiState, width: u16) -> PanelBody {
    if view.panel.kind == PanelKind::Todos {
        let todo = view.page.facts.todo.as_ref();
        let rows = todo::panel_rows(todo, width);
        let counter_total = rows.len();
        PanelBody {
            title: todo::panel_title(todo),
            rows,
            counter_total,
        }
    } else if view.panel.is_trust() || view.panel.is_write_auth() {
        let selection = if view.panel.is_trust() {
            view.panel.trust_selection
        } else {
            view.panel
                .write_auth_choice
                .map_or(0, WriteAuthChoice::index)
        };
        let rows = view
            .panel
            .lines
            .iter()
            .enumerate()
            .map(|(index, line)| {
                focus_row(
                    truncate_display(line, width),
                    index == selection,
                    Style::default(),
                )
            })
            .collect::<Vec<_>>();
        let counter_total = rows.len();
        PanelBody {
            title: view.panel.title.clone(),
            rows,
            counter_total,
        }
    } else {
        let rows = view
            .panel
            .lines
            .iter()
            .map(|line| Line::from(truncate_display(line, width)))
            .collect::<Vec<_>>();
        let counter_total = rows.len();
        PanelBody {
            title: view.panel.title.clone(),
            rows,
            counter_total,
        }
    }
}

/// The number of scrollable content rows the open panel has.
#[must_use]
pub fn row_count(view: &crate::TuiState) -> usize {
    match view.panel.kind {
        PanelKind::Todos => todo::panel_row_count(view.page.facts.todo.as_ref()),
        _ => view.panel.lines.len(),
    }
}
