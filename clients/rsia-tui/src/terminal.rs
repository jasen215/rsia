//! Terminal lifecycle: entry, restore on every exit path, and the exit watchdog.
//!
//! This module owns the alternate screen and raw mode. A [`TerminalSession`]
//! enters the interactive terminal and holds one [`RestoreGuard`], so the
//! cleanup runs exactly once on an explicit exit, on an error return, on a
//! panic (via [`install_panic_hook`]), or when the watchdog exits the process.
//! Every path funnels through [`restore_terminal`], which is idempotent.
//!
//! # Suspend
//!
//! No `SIGTSTP` handler is registered. Crossterm leaves raw mode passing
//! Ctrl-Z through as a key event, so an in-process suspend cannot strand the
//! terminal in raw mode; the interactive loop decides what Ctrl-Z means.
//!
//! # Why a watchdog thread
//!
//! A doubly-failed write or a hung drain can leave the UI unable to reach its
//! orderly exit. [`ExitWatchdog::spawn`] owns a dedicated thread parked on a
//! channel; [`ExitWatchdog::exit_now`] wakes it, it restores the terminal, and
//! only then calls [`std::process::exit`] with 130. [`ExitWatchdog::arm`] is a
//! softer path: it records a deadline the interactive loop reads, and never
//! exits on its own.

use std::io::{self, Stdout, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crossterm::cursor::{Hide, SetCursorStyle, Show};
use crossterm::event::{
    DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
    KeyboardEnhancementFlags, PopKeyboardEnhancementFlags, PushKeyboardEnhancementFlags,
};
use crossterm::execute;
use crossterm::style::Print;
use crossterm::terminal::{
    BeginSynchronizedUpdate, Clear, ClearType, EndSynchronizedUpdate, EnterAlternateScreen,
    LeaveAlternateScreen, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::Backend;
use ratatui::backend::CrosstermBackend;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;

use crate::redraw::render_status_only;
use crate::render_frame;
use crate::state::TuiState;

/// Writes one raw terminal sequence outside ratatui's frame buffer.
///
/// The sequence must not share ratatui's unflushed buffer, and stdout may be
/// redirected, so the controlling terminal is preferred.
pub(crate) fn write_sequence(bytes: &[u8]) -> io::Result<()> {
    if let Ok(mut tty) = std::fs::OpenOptions::new().write(true).open("/dev/tty") {
        tty.write_all(bytes)?;
        tty.flush()
    } else {
        let mut stdout = io::stdout().lock();
        stdout.write_all(bytes)?;
        stdout.flush()
    }
}

/// A [`Write`] sink that emits each call as one terminal sequence.
pub(crate) struct TerminalWriter;

impl Write for TerminalWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        write_sequence(bytes)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Wraps `inner` in tmux's DCS passthrough, doubling every ESC byte.
///
/// tmux only forwards an inner sequence inside a DCS passthrough, and the
/// inner ESC must be doubled so tmux does not consume it.
pub(crate) fn tmux_passthrough(inner: &str) -> String {
    format!(
        "\u{1b}Ptmux;{}\u{1b}\\",
        inner.replace('\u{1b}', "\u{1b}\u{1b}")
    )
}

/// Brackets a full repaint so the clear and the redraw reach the terminal as
/// one update. A backend without a synchronized mode keeps the no-ops.
pub trait FrameSync: Backend {
    fn begin_frame(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn end_frame(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl FrameSync for CrosstermBackend<Stdout> {
    fn begin_frame(&mut self) -> io::Result<()> {
        execute!(io::stdout(), BeginSynchronizedUpdate)
    }
    fn end_frame(&mut self) -> io::Result<()> {
        execute!(io::stdout(), EndSynchronizedUpdate)
    }
}

impl FrameSync for TestBackend {}

/// Shows the tracked terminal cursor at the composer caret for this frame.
///
/// A frame without a caret (an overlay covers the editor, or the terminal is
/// too small) leaves the position unset, which makes ratatui hide the cursor
/// (spec 60.23).
fn set_composer_cursor(state: &TuiState, frame: &mut ratatui::Frame<'_>) {
    if let Some(position) = crate::editor_cursor_position(state, frame.area()) {
        frame.set_cursor_position(position);
    }
}

/// A cloneable, thread-safe restore action.
type RestoreFn = Arc<dyn Fn() + Send + Sync>;

/// An idempotent, drop-driven terminal restore action.
pub struct RestoreGuard {
    restore: Option<Box<dyn FnMut() + Send>>,
}

impl RestoreGuard {
    /// Wraps `restore` so it runs at most once.
    pub fn new(restore: impl FnMut() + Send + 'static) -> Self {
        Self {
            restore: Some(Box::new(restore)),
        }
    }

    /// Runs the restore action now. A second call does nothing.
    pub fn restore(&mut self) {
        if let Some(mut restore) = self.restore.take() {
            restore();
        }
    }
}

impl Drop for RestoreGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

/// Which part of the view a frame redraws.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrawMode {
    /// The whole view: transcript, todo, editor, status, and hints.
    Full,
    /// Only the status and hints rows, over the previous frame.
    StatusOnly,
}

/// How long [`ExitWatchdog::arm`] gives the loop to exit on its own.
pub(crate) const EXIT_DEADLINE: Duration = Duration::from_secs(2);

/// Turns on `XTSHIFTESCAPE`, so Shift+drag reaches the terminal as a native
/// selection instead of being swallowed by mouse capture.
pub(crate) const XTSHIFT_ON: &str = "\u{1b}[>1s";

/// Turns `XTSHIFTESCAPE` back off, returning Shift+drag to the application.
pub(crate) const XTSHIFT_OFF: &str = "\u{1b}[>0s";

/// Set once the terminal has been restored, so repeats are no-ops.
static RESTORED: AtomicBool = AtomicBool::new(false);

/// The process-wide restore closure installed by [`install_panic_hook`].
static PROCESS_RESTORE: OnceLock<Mutex<Option<RestoreFn>>> = OnceLock::new();

/// Set once [`restore_process_terminal`] has cleaned up.
static PROCESS_RESTORED: AtomicBool = AtomicBool::new(false);

/// Returns the process to a usable terminal: cooked input, main screen, a
/// visible cursor, and no bracketed paste.
///
/// Idempotent. Failures are ignored because the terminal may already be gone,
/// and a failing cleanup must never mask the error that caused the exit.
pub fn restore_terminal() {
    if RESTORED.swap(true, Ordering::SeqCst) {
        return;
    }
    // Raw mode first: leaving the alternate screen while still raw can leave
    // the user without cooked input handling.
    let _ = crossterm::terminal::disable_raw_mode();
    let mut stdout = io::stdout();
    let _ = execute!(
        stdout,
        Print(XTSHIFT_OFF),
        PopKeyboardEnhancementFlags,
        LeaveAlternateScreen,
        SetCursorStyle::DefaultUserShape,
        Show,
        DisableMouseCapture,
        DisableBracketedPaste
    );
    let _ = stdout.flush();
}

/// The guard used by the interactive terminal.
///
/// It is a thin [`RestoreGuard`] over [`restore_terminal`], built for a
/// panicking exit too, so the session never leaves the user's terminal in raw
/// mode.
pub(crate) fn terminal_guard() -> RestoreGuard {
    RestoreGuard::new(restore_terminal)
}

/// Installs a panic hook that runs `restore` once, then delegates to the
/// previously installed hook.
///
/// The closure is also stored for [`restore_process_terminal`], so an orderly
/// exit and a panic share exactly one restore even if both happen.
///
/// Installing again replaces the stored restore: the last install wins. Panic
/// hooks chain, so an earlier hook still delegates to the one before it.
pub fn install_panic_hook(restore: impl Fn() + Send + Sync + 'static) {
    let restore: RestoreFn = Arc::new(restore);
    let slot = PROCESS_RESTORE.get_or_init(|| Mutex::new(None));
    *lock(slot) = Some(Arc::clone(&restore));

    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if let Some(restore) = take_process_restore() {
            restore();
        }
        previous(info);
    }));
}

/// Runs the restore installed by [`install_panic_hook`] once.
///
/// Later calls are no-ops, so an orderly exit that runs both this and the
/// guard's `Drop` still cleans up exactly once. With no closure installed it
/// falls back to [`restore_terminal`], so every exit path returns the terminal
/// to a usable state.
pub fn restore_process_terminal() {
    if PROCESS_RESTORED.swap(true, Ordering::SeqCst) {
        return;
    }
    match take_process_restore() {
        Some(restore) => restore(),
        None => restore_terminal(),
    }
}

/// Takes the stored restore closure, leaving the slot empty.
fn take_process_restore() -> Option<RestoreFn> {
    let slot = PROCESS_RESTORE.get()?;
    lock(slot).take()
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

/// The interactive terminal: alternate screen, raw mode, and one guard.
///
/// `B` defaults to the real crossterm backend. Tests parameterise it with
/// ratatui's [`TestBackend`](ratatui::backend::TestBackend) to inspect frames.
pub struct TerminalSession<B: Backend = CrosstermBackend<Stdout>> {
    guard: RestoreGuard,
    terminal: Terminal<B>,
    /// The last complete frame. `StatusOnly` patches this buffer because
    /// ratatui resets its back buffer after every draw.
    last: Option<Buffer>,
}

impl TerminalSession<CrosstermBackend<Stdout>> {
    /// Enters raw mode and the alternate screen in one flushed batch.
    ///
    /// The guard is created before anything is changed, so a failure halfway
    /// through still restores the terminal.
    pub fn enter(keyboard_enhancement: bool) -> io::Result<Self> {
        let guard = terminal_guard();
        // A fresh session may follow an earlier restore (for example a menu
        // that opened and closed the UI), so re-arm the idempotency flag.
        RESTORED.store(false, Ordering::SeqCst);

        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(
            stdout,
            EnterAlternateScreen,
            Clear(ClearType::All),
            Hide,
            EnableMouseCapture,
            Print(XTSHIFT_ON),
            EnableBracketedPaste
        )?;
        // The composer caret is the tracked terminal cursor, not a reversed
        // cell. Ask for a blinking block; terminals and user settings may
        // override the shape or the blink (spec 60.23).
        execute!(stdout, SetCursorStyle::BlinkingBlock)?;
        if keyboard_enhancement {
            // `DISAMBIGUATE_ESCAPE_CODES` makes Shift+Enter a distinct key on
            // terminals that implement the kitty keyboard protocol (60.2 §3.8).
            // `REPORT_EVENT_TYPES` is what makes `Repeat` and `Release` arrive,
            // which the activation guard needs (60.15 §3.5).
            execute!(
                stdout,
                PushKeyboardEnhancementFlags(
                    KeyboardEnhancementFlags::DISAMBIGUATE_ESCAPE_CODES
                        | KeyboardEnhancementFlags::REPORT_EVENT_TYPES
                )
            )?;
        }

        let terminal = Terminal::new(CrosstermBackend::new(stdout))?;
        Ok(Self {
            guard,
            terminal,
            last: None,
        })
    }
}

impl<B: FrameSync> TerminalSession<B>
where
    B::Error: std::error::Error + Send + Sync + 'static,
{
    /// The terminal size as `(width, height)`.
    pub fn size(&self) -> io::Result<(u16, u16)> {
        let size = self.terminal.size().map_err(io::Error::other)?;
        Ok((size.width, size.height))
    }

    /// Draws one frame in `mode`.
    ///
    /// A full frame is rendered into the backend and cached. A status-only
    /// frame patches the cached frame and flushes it whole, because ratatui
    /// blanks the back buffer between draws: rendering only the status and
    /// composer status rows into it would clear the transcript, top bar, and
    /// editor.
    pub fn draw(&mut self, state: &TuiState, mode: DrawMode) -> io::Result<()> {
        match mode {
            DrawMode::Full => {
                // A scrolling transcript shifts rows under a terminal diff.
                // Rebuilding wide characters from the cached cell state can
                // leave stale half-cells, so every full frame repaints every
                // cell: first a blank pass resets the diff baseline, then the
                // real frame. The synchronized bracket keeps both invisible.
                self.terminal.backend_mut().begin_frame()?;
                self.terminal
                    .draw(|frame| frame.buffer_mut().reset())
                    .map_err(io::Error::other)?;
                let completed = self
                    .terminal
                    .draw(|frame| {
                        render_frame(state, frame);
                        set_composer_cursor(state, frame);
                    })
                    .map_err(io::Error::other)?;
                let buffer = completed.buffer.clone();
                // `Frame::set_cursor_position` makes ratatui show and position
                // the cursor after flushing the buffer, inside this
                // synchronized bracket (spec 60.23, formerly 60.9).
                self.terminal.backend_mut().end_frame()?;
                self.last = Some(buffer);
            }
            DrawMode::StatusOnly => {
                let size = self.terminal.size().map_err(io::Error::other)?;
                let area = Rect::new(0, 0, size.width, size.height);
                let mut buffer = match self.last.take() {
                    Some(buffer) if buffer.area == area => buffer,
                    _ => Buffer::empty(area),
                };
                render_status_only(state, &mut buffer, area.width, area.height);
                self.terminal
                    .draw(|frame| {
                        *frame.buffer_mut() = buffer.clone();
                        set_composer_cursor(state, frame);
                    })
                    .map_err(io::Error::other)?;
                self.last = Some(buffer);
            }
        }
        Ok(())
    }

    /// Restores the terminal and exits the process with `code`.
    pub fn restore_and_exit(mut self, code: u8) -> ! {
        self.guard.restore();
        // Run an installed custom restore closure too; the guard's
        // `restore_terminal` above is idempotent with it.
        restore_process_terminal();
        std::process::exit(i32::from(code));
    }
}

/// A dedicated thread that restores the terminal and exits on demand.
///
/// The thread outlives the session that spawned it. [`Self::exit_now`] is the
/// hard path for a wedged UI; [`Self::arm`] only publishes a deadline, which
/// the terminal input reader also reads through a clone so a second Ctrl-C can
/// exit without the UI loop observing it.
#[derive(Clone)]
pub struct ExitWatchdog {
    sender: Sender<()>,
    deadline: Arc<AtomicU64>,
    approval_open: Arc<AtomicBool>,
    selection_open: Arc<AtomicBool>,
}

impl ExitWatchdog {
    /// Starts the watchdog thread.
    ///
    /// The thread exits quietly if the sender is dropped without a signal.
    pub fn spawn() -> Self {
        let (sender, receiver) = mpsc::channel::<()>();
        let spawned = std::thread::Builder::new()
            .name("rsia-exit-watchdog".to_string())
            .spawn(move || {
                let Ok(()) = receiver.recv() else {
                    return;
                };
                restore_terminal();
                restore_process_terminal();
                std::process::exit(130);
            });
        // A watchdog that cannot start is not fatal: the other exit paths
        // (guard, panic hook, explicit exit) still restore the terminal.
        if let Err(error) = spawned {
            tracing::warn!("rsia-tui: exit watchdog unavailable: {error}");
        }
        Self {
            sender,
            deadline: Arc::new(AtomicU64::new(0)),
            approval_open: Arc::new(AtomicBool::new(false)),
            selection_open: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Restores the terminal and exits with 130 on the watchdog thread.
    pub fn exit_now(&self) {
        let _ = self.sender.send(());
    }

    /// Records a 2 s deadline starting now. Never exits by itself.
    pub fn arm(&self) {
        let millis = u64::try_from(deadline_epoch().elapsed().as_millis()).unwrap_or(u64::MAX);
        let grace = u64::try_from(EXIT_DEADLINE.as_millis()).unwrap_or(u64::MAX);
        self.deadline
            .store(millis.saturating_add(grace), Ordering::SeqCst);
    }

    /// The deadline set by [`Self::arm`], in the interactive loop's clock.
    pub fn deadline(&self) -> Option<Instant> {
        let millis = self.deadline.load(Ordering::SeqCst);
        (millis != 0).then(|| deadline_epoch() + Duration::from_millis(millis))
    }

    /// Whether an armed cancel window is still open at this instant.
    ///
    /// This is independent of the UI loop: the terminal reader calls it for
    /// every Ctrl-C key and exits directly when a second press lands inside
    /// the window, even if the loop itself is wedged.
    #[must_use]
    pub fn within_cancel_window(&self) -> bool {
        let millis = self.deadline.load(Ordering::SeqCst);
        if millis == 0 {
            return false;
        }
        let now = u64::try_from(deadline_epoch().elapsed().as_millis()).unwrap_or(u64::MAX);
        now <= millis
    }

    /// Records whether an approval modal currently owns input.
    ///
    /// While it does, a second Ctrl-C must be swallowed by the modal rather
    /// than force-exiting from the terminal reader.
    pub fn set_approval_open(&self, open: bool) {
        self.approval_open.store(open, Ordering::SeqCst);
    }

    /// Whether an approval modal currently owns input.
    #[must_use]
    pub fn approval_open(&self) -> bool {
        self.approval_open.load(Ordering::SeqCst)
    }

    /// Records whether a copy selection is live.
    ///
    /// While one is, Ctrl-C copies instead of interrupting, so the terminal
    /// reader must not force-exit on that key.
    pub fn set_selection_open(&self, open: bool) {
        self.selection_open.store(open, Ordering::SeqCst);
    }

    /// Whether a copy selection is live.
    #[must_use]
    pub fn selection_open(&self) -> bool {
        self.selection_open.load(Ordering::SeqCst)
    }

    /// Whether a Ctrl-C should exit the process without the UI loop.
    ///
    /// Only a second press inside the cancel window qualifies, and only when
    /// neither an approval modal nor a live selection owns the key: both make
    /// the loop's Ctrl-C path the correct one.
    #[must_use]
    pub(crate) fn should_force_exit(&self) -> bool {
        !self.approval_open() && !self.selection_open() && self.within_cancel_window()
    }
}

/// The monotonic base the watchdog deadline is measured from.
fn deadline_epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{DetailLevel, SessionRef};
    use crate::view::{ModelPickerState, SessionPickerState};
    use ratatui::backend::TestBackend;

    #[test]
    fn passthrough_doubles_every_escape_byte() {
        assert_eq!(
            tmux_passthrough("\u{1b}]9;hi\u{7}"),
            "\u{1b}Ptmux;\u{1b}\u{1b}]9;hi\u{7}\u{1b}\\"
        );
        assert_eq!(
            tmux_passthrough("a\u{1b}b"),
            "\u{1b}Ptmux;a\u{1b}\u{1b}b\u{1b}\\"
        );
    }
    use rsia_client::ResumeStatus;
    use rsia_protocol::{AgentId, Cursor, Page, SessionId, SessionSummary, Timestamp, WorkspaceId};
    use rsia_ui_model::{UiFacts, UiPage};

    fn view() -> TuiState {
        let page = UiPage {
            session_id: SessionId::new(),
            agent_id: AgentId::parse("agent-a").unwrap(),
            workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
            title: "fixture".to_string(),
            security_profile: None,
            last_seq: 0,
            nodes: Vec::new(),
            facts: UiFacts::default(),
            has_more: false,
            next_before_seq: None,
        };
        TuiState {
            agent: "agent".to_string(),
            workspace: "workspace".to_string(),
            directory: "workspace".to_string(),
            branch: None,
            session: SessionRef::from_page(&page),
            notes: Vec::new(),
            picker: SessionPickerState::default(),
            model_picker: ModelPickerState::default(),
            effort_picker: crate::view::EffortPickerState::default(),
            session_effort: crate::session_effort::SessionEffortState::default(),
            session_model: Default::default(),
            page,
            connection: ResumeStatus::Attached,
            draft: "hello".to_string(),
            draft_cursor: 5,
            draft_selection: None,
            shell_run: None,
            transcript_scroll: 0,
            detail: DetailLevel::default(),
            spinner_frame: 0,
            panel: crate::PanelState::default(),
            expanded_tool: None,
            pending_load_older: false,
            approval: Default::default(),
            note: None,
            pending_submit: false,
            queued_inputs: Vec::new(),
            step_output_tokens: None,
            step_elapsed: None,
            copy: crate::copy::CopyState::default(),
            completion: crate::state::CompletionState::default(),
            skills: Vec::new(),
            skills_available: false,
            mcp_configured: None,
            replay_active: false,
            replay: None,
            catching_up: false,
            keybindings: rsia_keymap::DEFAULT_BINDINGS.to_vec(),
        }
    }

    fn test_session() -> TerminalSession<TestBackend> {
        TerminalSession {
            guard: RestoreGuard::new(|| {}),
            terminal: Terminal::new(TestBackend::new(80, 24)).expect("test backend"),
            last: None,
        }
    }
    // -- Status-frame fixtures -------------------------------------------------

    fn summary(index: usize) -> SessionSummary {
        SessionSummary {
            session_id: SessionId::parse(&format!("01JCE7Y8Z6QK4M2N8V3T5B9X{index:02}"))
                .expect("fixture id"),
            agent_id: AgentId::parse("agent-a").expect("fixture agent"),
            workspace_id: format!("ws{index:02}"),
            created_at: Timestamp::from_millis(0),
            last_seq: 3,
            turn_count: 2,
            archived: false,
            origin: None,
            security_profile: None,
        }
    }

    fn page_of(range: std::ops::Range<usize>, has_more: bool) -> Page<SessionSummary> {
        Page {
            items: range.map(summary).collect(),
            next_cursor: has_more.then(|| Cursor::new("next")),
            has_more,
        }
    }

    fn inside(rect: Rect, x: u16, y: u16) -> bool {
        x >= rect.x
            && x < rect.x.saturating_add(rect.width)
            && y >= rect.y
            && y < rect.y.saturating_add(rect.height)
    }

    /// The changed cells that no `allowed` rect covers.
    fn changed_cells_outside(
        before: &Buffer,
        after: &Buffer,
        area: Rect,
        allowed: &[Rect],
    ) -> Vec<(u16, u16)> {
        let mut outside = Vec::new();
        for y in area.y..area.y.saturating_add(area.height) {
            for x in area.x..area.x.saturating_add(area.width) {
                if before[(x, y)] != after[(x, y)]
                    && !allowed.iter().any(|rect| inside(*rect, x, y))
                {
                    outside.push((x, y));
                }
            }
        }
        outside
    }

    #[test]
    fn shift_drag_handoff_sequences_are_the_expected_bytes() {
        assert_eq!(XTSHIFT_ON.as_bytes(), b"\x1b[>1s");
        assert_eq!(XTSHIFT_OFF.as_bytes(), b"\x1b[>0s");
    }

    #[test]
    fn cursor_style_commands_are_the_expected_bytes() {
        use crossterm::Command;

        let mut blink = String::new();
        SetCursorStyle::BlinkingBlock
            .write_ansi(&mut blink)
            .expect("blinking block is a valid DECSCUSR command");
        assert_eq!(blink, "\u{1b}[1 q");

        let mut reset = String::new();
        SetCursorStyle::DefaultUserShape
            .write_ansi(&mut reset)
            .expect("the default shape is a valid DECSCUSR command");
        assert_eq!(reset, "\u{1b}[0 q");
    }

    #[test]
    fn draw_shows_and_positions_the_hardware_cursor() {
        let state = view();
        let mut session = test_session();

        session.draw(&state, DrawMode::Full).expect("full frame");
        let area = session.terminal.backend().buffer().area;
        let (x, y) = crate::editor_cursor_position(&state, area).expect("composer cursor");
        assert_eq!(
            session.terminal.backend().cursor_position(),
            ratatui::layout::Position::new(x, y)
        );
        assert!(
            session.terminal.backend().cursor_visible(),
            "the hardware cursor is the composer caret and must be visible"
        );

        session
            .draw(&state, DrawMode::StatusOnly)
            .expect("status frame");
        assert_eq!(
            session.terminal.backend().cursor_position(),
            ratatui::layout::Position::new(x, y)
        );
        assert!(
            session.terminal.backend().cursor_visible(),
            "a status-only frame must keep the caret visible"
        );
    }

    #[test]
    fn an_overlay_hides_the_hardware_cursor() {
        let mut state = view();
        let mut session = test_session();

        session.draw(&state, DrawMode::Full).expect("full frame");
        assert!(session.terminal.backend().cursor_visible());

        state.picker.open = true;
        session.draw(&state, DrawMode::Full).expect("picker frame");
        assert!(
            !session.terminal.backend().cursor_visible(),
            "an overlay must hide the composer caret"
        );
    }

    #[test]
    fn status_only_preserves_the_cached_full_frame() {
        let mut state = view();
        let mut session = test_session();

        session.draw(&state, DrawMode::Full).expect("full frame");
        let before = session.terminal.backend().buffer().clone();
        let area = before.area;
        let plan = crate::layout::plan(area, &state);

        state.directory = "changed".to_string();
        session
            .draw(&state, DrawMode::StatusOnly)
            .expect("status frame");
        let after = session.terminal.backend().buffer().clone();

        let allowed: Vec<Rect> = [Some(plan.status), plan.composer_status, plan.hints]
            .into_iter()
            .flatten()
            .collect();
        let outside = changed_cells_outside(&before, &after, area, &allowed);
        let status_changed = changed_cells_outside(&before, &after, plan.status, &[]).len();

        assert!(
            outside.is_empty(),
            "status-only draw touched {} cells outside the status/composer/hints rows: {outside:?}",
            outside.len()
        );
        assert!(
            status_changed > 0,
            "the status row must change with the identity"
        );
    }

    #[test]
    fn a_status_only_frame_never_writes_under_an_overlay() {
        let mut state = view();
        // The picker owns the content area, and the draft keeps the composer
        // status rect in the plan, so the slow-reconnect patch would write
        // under the overlay without the covered-row rule (spec 60.18 §3.5).
        state.picker.open_page(page_of(0..40, true), 120_000);
        // Select the last row so the damaged row is the one just above the
        // pinned load-more marker.
        state.picker.selected = 39;
        let mut session = test_session();

        session.draw(&state, DrawMode::Full).expect("picker frame");
        let before = session.terminal.backend().buffer().clone();
        let area = before.area;
        let plan = crate::layout::plan(area, &state);
        assert!(
            plan.composer_status.is_some(),
            "the fixture must have a composer status row for the damage to apply"
        );

        state.directory = "changed".to_string();
        session
            .draw(&state, DrawMode::StatusOnly)
            .expect("status frame");
        let after = session.terminal.backend().buffer().clone();

        let allowed: Vec<Rect> = [Some(plan.status), plan.hints]
            .into_iter()
            .flatten()
            .collect();
        let outside = changed_cells_outside(&before, &after, area, &allowed);
        let status_changed = changed_cells_outside(&before, &after, plan.status, &[]).len();
        assert!(
            outside.is_empty(),
            "a status frame must never erase overlay rows: {outside:?}"
        );
        assert!(
            status_changed > 0,
            "the status row itself must still refresh"
        );

        // The user-visible contract: every session row the picker showed
        // before the status frame is still on screen after it.
        let screen: String = (0..area.height)
            .map(|y| {
                (0..area.width)
                    .map(|x| after[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        for row in ["ws38", "ws39", "load more"] {
            assert!(screen.contains(row), "the overlay lost {row}:\n{screen}");
        }
        assert!(
            !screen.contains("detail:"),
            "composer status text leaked into the overlay:\n{screen}"
        );
    }

    #[test]
    fn an_armed_cancel_window_can_exit_without_the_loop() {
        let (sender, receiver) = mpsc::channel();
        let watchdog = ExitWatchdog {
            sender,
            deadline: Arc::new(AtomicU64::new(0)),
            approval_open: Arc::new(AtomicBool::new(false)),
            selection_open: Arc::new(AtomicBool::new(false)),
        };
        assert!(
            !watchdog.within_cancel_window(),
            "an unarmed watchdog must not classify a Ctrl-C as a second press"
        );
        watchdog.arm();
        assert!(
            watchdog.within_cancel_window(),
            "arm opens the window the terminal reader reads"
        );
        watchdog.exit_now();
        assert!(
            receiver.try_recv().is_ok(),
            "the watchdog signal must be independent of the UI loop"
        );
    }

    #[test]
    fn an_open_approval_or_selection_keeps_ctrl_c_in_the_loop() {
        let (sender, _receiver) = mpsc::channel();
        let watchdog = ExitWatchdog {
            sender,
            deadline: Arc::new(AtomicU64::new(0)),
            approval_open: Arc::new(AtomicBool::new(false)),
            selection_open: Arc::new(AtomicBool::new(false)),
        };
        watchdog.arm();
        assert!(
            watchdog.should_force_exit(),
            "an armed window with nothing open is a second press"
        );

        watchdog.set_approval_open(true);
        assert!(
            !watchdog.should_force_exit(),
            "a modal owns Ctrl-C, so the reader must leave it alone"
        );
        watchdog.set_approval_open(false);

        watchdog.set_selection_open(true);
        assert!(watchdog.selection_open());
        assert!(
            !watchdog.should_force_exit(),
            "a live selection makes Ctrl-C a copy, not an exit"
        );
        watchdog.set_selection_open(false);
        assert!(!watchdog.selection_open());
        assert!(watchdog.should_force_exit());
    }
}
