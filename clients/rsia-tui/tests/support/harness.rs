//! A recording frontend and an interactive-loop harness for acceptance tests.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use rsia_tui::stream::EventQueue;
use rsia_tui::theme::{BackgroundProbe, Environment, Theme, ThemeMode};
use rsia_tui::{
    Clipboard, CopyState, DrawMode, Frontend, InputEvent, PanelKind, ResumeStatus, RunOptions,
    TuiError, TuiState, UiMode, render_buffer, run_with, run_with_queue,
};
use rsia_ui_model::{UiBlock, UiNodeKind, UiPage};
use tokio::sync::mpsc;
use tokio::time::Instant as TokioInstant;

use super::fake_daemon::{
    FakeDaemon, fake_active_turn_with_text, fake_flaky, fake_flaky_with_text,
    fake_with_active_turn, fake_with_approval, fake_with_cancellable_turn, fake_with_page,
    fake_with_page_text, start_against,
};

/// One recorded frame, including the state the frontend was asked to draw.
#[derive(Clone)]
pub struct Recorded {
    pub mode: DrawMode,
    pub text: String,
    pub page: UiPage,
    pub connection: ResumeStatus,
    /// The active theme when this frame was drawn.
    pub theme: Theme,
    /// The loop's virtual clock when this frame was drawn.
    pub at: TokioInstant,
    /// The editor draft at draw time.
    pub draft: String,
    /// The editor cursor as a character offset at draw time.
    pub draft_cursor: usize,
    /// The concatenated text blocks of the page's first assistant message.
    pub assistant: String,
    /// The copy selection and autoscroll at draw time.
    pub copy: CopyState,
    /// The completion overlay state at draw time.
    pub completion: rsia_tui::CompletionState,
    /// Whether the session picker is open.
    pub picker_open: bool,
    /// The picker's selected index.
    pub picker_selected: usize,
    /// Whether the model picker is open.
    pub model_picker_open: bool,
    /// The model picker's selected index.
    pub model_picker_selected: usize,
    /// The client-derived session model override at draw time.
    pub session_model: Option<(String, String)>,
    /// The client-derived effort override at draw time.
    pub effort: Option<String>,
    /// Whether the effort picker is open.
    pub effort_picker_open: bool,
    /// The effort picker's selected index.
    pub effort_picker_selected: usize,
    /// Whether the unified panel is open.
    pub panel_open: bool,
    /// The unified panel's kind, when one is open.
    pub panel_kind: Option<PanelKind>,
    /// The number of transcript cards (`TuiState.notes`) at draw time.
    pub notes: usize,
    /// The transient status note at draw time.
    pub status_note: Option<String>,
    /// The replay mirror at draw time: `(applied, through)`.
    pub replay: Option<(u64, u64)>,
    /// Whether the loop mirrored a deep queue at draw time.
    pub catching_up: bool,
}

impl Recorded {
    /// Whether this frame is a slow-reconnect heartbeat: status rows only, with
    /// the attempt note on screen.
    pub fn is_slow_status(&self) -> bool {
        self.mode == DrawMode::StatusOnly
            && self.text.contains("reconnecting in")
            && self.text.contains("attempt")
    }
}

#[derive(Clone, Default)]
pub struct Frames(Arc<Mutex<Vec<Recorded>>>);

impl Frames {
    fn push(&self, record: Recorded) {
        self.0
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .push(record);
    }

    /// A snapshot of every frame recorded so far.
    pub fn snapshot(&self) -> Vec<Recorded> {
        self.0
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// Whether any recorded frame's text contains `needle`, without cloning
    /// the history.
    pub fn contains(&self, needle: &str) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .iter()
            .any(|frame| frame.text.contains(needle))
    }
}

pub struct RecordingFrontend {
    frames: Frames,
    width: u16,
    height: u16,
}

impl Frontend for RecordingFrontend {
    fn draw(&mut self, state: &TuiState, mode: DrawMode) -> Result<(), TuiError> {
        let buffer = render_buffer(state, self.width, self.height);
        let width = usize::from(self.width);
        let text = buffer
            .content()
            .chunks(width)
            .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        self.frames.push(Recorded {
            at: TokioInstant::now(),
            mode,
            text,
            page: state.page.clone(),
            connection: state.connection.clone(),
            theme: rsia_tui::theme::theme(),
            draft: state.draft.clone(),
            draft_cursor: state.draft_cursor,
            assistant: assistant_text(state),
            copy: state.copy.clone(),
            completion: state.completion.clone(),
            picker_open: state.picker.open,
            picker_selected: state.picker.selected,
            model_picker_open: state.model_picker.open,
            model_picker_selected: state.model_picker.selected,
            session_model: state.session_model.pair().cloned(),
            effort: state.session_effort.level().map(str::to_string),
            effort_picker_open: state.effort_picker.open,
            effort_picker_selected: state.effort_picker.selected,
            panel_open: state.panel.open,
            panel_kind: state.panel.open.then_some(state.panel.kind),
            notes: state.notes.len(),
            status_note: state.note.as_ref().map(|note| note.text.clone()),
            replay: state.replay,
            catching_up: state.catching_up,
        });
        Ok(())
    }
}

/// The concatenated text blocks of the page's first assistant message, if any.
pub fn assistant_text(state: &TuiState) -> String {
    state
        .page
        .nodes
        .iter()
        .find_map(|node| match &node.kind {
            UiNodeKind::AssistantMessage { blocks, .. } => Some(
                blocks
                    .iter()
                    .map(|block| match block {
                        UiBlock::Text(text) => text.clone(),
                        UiBlock::Reasoning(_) => String::new(),
                    })
                    .collect::<String>(),
            ),
            _ => None,
        })
        .unwrap_or_default()
}

/// Drives the real interactive loop against a fake daemon.
pub struct Harness {
    frames: Frames,
    input: Option<mpsc::Sender<InputEvent>>,
    handle: tokio::task::JoinHandle<Result<u8, TuiError>>,
    pub daemon: FakeDaemon,
}

/// The optional loop overrides a constructor can inject; every field defaults
/// to the plain headless loop (spec 70.1 §6 adds the paste reader).
#[derive(Default)]
struct HarnessOptions {
    queue: Option<EventQueue>,
    releases_reported: bool,
    default_model_writer: Option<Arc<dyn rsia_tui::DefaultModelWriter>>,
    paste_reader: Option<Arc<dyn rsia_tui::ClipboardReader>>,
    /// The explicit palette choice for startup resolution.
    theme: Option<ThemeMode>,
    /// The injected background probe. A headless loop never probes on its own,
    /// so `None` means no detection; supply a fake to control the result.
    theme_probe: Option<Arc<dyn BackgroundProbe>>,
}

impl Harness {
    /// The shared startup bundle, so every constructor opens the same session.
    fn startup(factory: rsia_tui::SessionFactory) -> rsia_tui::Startup {
        rsia_tui::Startup {
            factory,
            agent_id: rsia_protocol::AgentId::parse("agent-a").unwrap(),
            workspace_id: Some(rsia_protocol::WorkspaceId::parse("workspace-a").unwrap()),
            cwd: std::path::PathBuf::from("/tmp/rsia-acceptance"),
            client_id: rsia_protocol::ClientId::new(),
            session: None,
        }
    }

    /// Starts the loop against a daemon the caller already built.
    pub fn with_daemon(
        factory: rsia_tui::SessionFactory,
        daemon: FakeDaemon,
        width: u16,
        height: u16,
    ) -> Self {
        Self::from_startup(
            Self::startup(factory),
            daemon,
            width,
            height,
            HarnessOptions {
                queue: None,
                releases_reported: false,
                default_model_writer: None,
                paste_reader: None,
                ..HarnessOptions::default()
            },
        )
    }

    /// Starts the loop with an injected default-model writer.
    pub fn with_default_writer(
        daemon: (rsia_tui::SessionFactory, FakeDaemon),
        width: u16,
        height: u16,
        writer: Arc<dyn rsia_tui::DefaultModelWriter>,
    ) -> Self {
        let (factory, daemon) = daemon;
        Self::from_startup(
            Self::startup(factory),
            daemon,
            width,
            height,
            HarnessOptions {
                queue: None,
                releases_reported: false,
                default_model_writer: Some(writer),
                paste_reader: None,
                ..HarnessOptions::default()
            },
        )
    }

    /// Starts the loop with an injected clipboard reader, so paste tests
    /// never touch the real pasteboard (spec 70.1 §6).
    pub fn with_paste_reader(
        daemon: (rsia_tui::SessionFactory, FakeDaemon),
        width: u16,
        height: u16,
        reader: Arc<dyn rsia_tui::ClipboardReader>,
    ) -> Self {
        let (factory, daemon) = daemon;
        Self::from_startup(
            Self::startup(factory),
            daemon,
            width,
            height,
            HarnessOptions {
                paste_reader: Some(reader),
                ..HarnessOptions::default()
            },
        )
    }

    /// A harness whose loop is told the terminal reports `Repeat`/`Release`.
    pub fn with_release_events(
        daemon: (rsia_tui::SessionFactory, FakeDaemon),
        width: u16,
        height: u16,
    ) -> Self {
        let (factory, daemon) = daemon;
        Self::from_startup(
            Self::startup(factory),
            daemon,
            width,
            height,
            HarnessOptions {
                queue: None,
                releases_reported: true,
                default_model_writer: None,
                paste_reader: None,
                ..HarnessOptions::default()
            },
        )
    }

    /// Starts the loop with a caller-owned, possibly pre-filled event queue.
    pub fn with_queue(
        factory: rsia_tui::SessionFactory,
        daemon: FakeDaemon,
        width: u16,
        height: u16,
        queue: EventQueue,
    ) -> Self {
        Self::from_startup(
            Self::startup(factory),
            daemon,
            width,
            height,
            HarnessOptions {
                queue: Some(queue),
                releases_reported: false,
                default_model_writer: None,
                paste_reader: None,
                ..HarnessOptions::default()
            },
        )
    }

    /// A caller-owned queue plus an injected clipboard reader.
    ///
    /// The queue lets a test keep the loop permanently busy; the reader lets
    /// the same test drive an upload notice without touching the pasteboard.
    pub fn with_queue_and_paste_reader(
        factory: rsia_tui::SessionFactory,
        daemon: FakeDaemon,
        width: u16,
        height: u16,
        queue: EventQueue,
        reader: Arc<dyn rsia_tui::ClipboardReader>,
    ) -> Self {
        Self::from_startup(
            Self::startup(factory),
            daemon,
            width,
            height,
            HarnessOptions {
                queue: Some(queue),
                paste_reader: Some(reader),
                ..HarnessOptions::default()
            },
        )
    }

    /// A caller-owned queue on a terminal that reports `Repeat`/`Release`.
    pub fn with_queue_release_events(
        factory: rsia_tui::SessionFactory,
        daemon: FakeDaemon,
        width: u16,
        height: u16,
        queue: EventQueue,
    ) -> Self {
        Self::from_startup(
            Self::startup(factory),
            daemon,
            width,
            height,
            HarnessOptions {
                queue: Some(queue),
                releases_reported: true,
                default_model_writer: None,
                paste_reader: None,
                ..HarnessOptions::default()
            },
        )
    }

    /// Starts the loop with an explicit theme choice and background probe.
    pub fn with_theme(
        factory: rsia_tui::SessionFactory,
        daemon: FakeDaemon,
        width: u16,
        height: u16,
        theme: Option<ThemeMode>,
        theme_probe: Option<Arc<dyn BackgroundProbe>>,
    ) -> Self {
        Self::from_startup(
            Self::startup(factory),
            daemon,
            width,
            height,
            HarnessOptions {
                theme,
                theme_probe,
                ..HarnessOptions::default()
            },
        )
    }

    fn from_startup(
        startup: rsia_tui::Startup,
        daemon: FakeDaemon,
        width: u16,
        height: u16,
        options: HarnessOptions,
    ) -> Self {
        let HarnessOptions {
            queue,
            releases_reported,
            default_model_writer,
            paste_reader,
            theme,
            theme_probe,
        } = options;
        let options = RunOptions {
            startup,
            mode: UiMode::Headless { width, height },
            // Every harness copy goes nowhere: tests must never touch the
            // developer's real clipboard.
            clipboard: Some(Clipboard::discard()),
            releases_reported,
            default_model_writer,
            paste_reader,
            theme,
            theme_probe,
            // Pin a clean environment so the developer machine's NO_COLOR or
            // RSIA_THEME can never change what a test observes.
            theme_environment: Some(Environment::default()),
        };
        let frames = Frames::default();
        let frontend = RecordingFrontend {
            frames: frames.clone(),
            width,
            height,
        };
        let (input, rx) = mpsc::channel(4096);
        let handle = match queue {
            Some(queue) => tokio::spawn(run_with_queue(options, frontend, rx, queue)),
            None => tokio::spawn(run_with(options, frontend, rx)),
        };
        Self {
            frames,
            input: Some(input),
            handle,
            daemon,
        }
    }

    /// Starts the loop against a daemon built by `fake`.
    pub fn new(daemon: (rsia_tui::SessionFactory, FakeDaemon), width: u16, height: u16) -> Self {
        let (factory, daemon) = daemon;
        Self::with_daemon(factory, daemon, width, height)
    }

    /// Starts the loop against the default first-page daemon.
    pub fn first_page(width: u16, height: u16) -> Self {
        Self::new(fake_with_page(0), width, height)
    }

    /// Starts the loop against the default first-page daemon with the
    /// discard clipboard, for copy tests that assert on the status note.
    ///
    /// A headless loop draws only when input arrives, but a copy test needs
    /// the first frame's geometry before it can click, so it primes one
    /// frame. The default first page is empty, so this fixture carries one
    /// assistant message for the click to select.
    pub fn first_page_with_clipboard(width: u16, height: u16) -> Self {
        let harness = Self::new(fake_with_page_text("hello world"), width, height);
        harness.prime_frame(width, height);
        harness
    }

    /// Starts a page with one assistant message and a running turn.
    pub fn active_turn_with_text(width: u16, height: u16, text: &str) -> Self {
        let harness = Self::new(fake_active_turn_with_text(text), width, height);
        harness.prime_frame(width, height);
        harness
    }

    /// Starts a page with one assistant message that then drops into a
    /// reconnect, leaving a connection note on screen.
    pub fn flaky_with_text(width: u16, height: u16) -> Self {
        let harness = Self::new(fake_flaky_with_text("hello world"), width, height);
        harness.prime_frame(width, height);
        harness
    }

    /// Queues one no-op resize, which makes a headless loop draw its first
    /// full frame and record the geometry copy tests need.
    pub fn prime_frame(&self, width: u16, height: u16) {
        self.push(InputEvent::Resize(width, height));
    }

    /// Starts the loop against a page whose single message has 120 lines, so
    /// the transcript overflows the window and both edges have scroll room.
    pub fn tall_transcript(width: u16, height: u16) -> Self {
        // Blank lines keep every line a hard paragraph; the markdown renderer
        // joins soft-wrapped single newlines into one paragraph.
        let text = (0..120)
            .map(|index| format!("line {index:03}"))
            .collect::<Vec<_>>()
            .join("\n\n");
        let harness = Self::new(fake_with_page_text(&text), width, height);
        harness.prime_frame(width, height);
        harness
    }

    /// Starts the loop against a daemon that drops the first attach.
    pub fn flaky(width: u16, height: u16) -> Self {
        Self::new(fake_flaky(), width, height)
    }

    /// Starts the loop against a daemon with an active turn.
    pub fn active_turn(width: u16, height: u16) -> Self {
        Self::new(fake_with_active_turn(0), width, height)
    }

    /// Starts with a running turn that finishes on cancel, and `draft` typed
    /// into the composer.
    pub fn active_turn_with_draft(width: u16, height: u16, draft: &str) -> Self {
        let harness = Self::new(fake_with_cancellable_turn(), width, height);
        for character in draft.chars() {
            harness.push_key(KeyCode::Char(character), KeyModifiers::NONE);
        }
        harness
    }

    /// Starts the loop against a daemon with one pending approval.
    pub fn approval(width: u16, height: u16) -> Self {
        let id = rsia_protocol::ApprovalId::new().to_string();
        Self::new(fake_with_approval(&id), width, height)
    }

    /// Starts the loop against a daemon whose pending approval id is `id`.
    pub fn approval_with_id(width: u16, height: u16, id: &str) -> Self {
        Self::new(fake_with_approval(id), width, height)
    }

    /// Starts startup only, for tests that inspect the opened session.
    pub async fn open(
        daemon: (rsia_tui::SessionFactory, FakeDaemon),
    ) -> (rsia_tui::OpenedSession, FakeDaemon) {
        start_against(daemon).await
    }

    pub fn push(&self, event: InputEvent) {
        self.input
            .as_ref()
            .expect("input still open")
            .try_send(event)
            .expect("input capacity");
    }

    pub fn push_key(&self, code: KeyCode, modifiers: KeyModifiers) {
        self.push(InputEvent::Key(KeyEvent::new(code, modifiers)));
    }

    /// Types `text` as one key event per character, then yields once so the
    /// loop can drain the queue before the caller presses Enter.
    pub async fn type_text(&mut self, text: &str) {
        for character in text.chars() {
            self.push_key(KeyCode::Char(character), KeyModifiers::NONE);
        }
        tokio::task::yield_now().await;
    }

    /// Presses Enter and yields once.
    pub async fn enter(&mut self) {
        self.press(KeyCode::Enter, KeyModifiers::NONE).await;
    }

    /// Presses one key and yields once so the loop processes it before the
    /// caller inspects frames or sends the next event.
    pub async fn press(&mut self, code: KeyCode, modifiers: KeyModifiers) {
        self.push_key(code, modifiers);
        tokio::task::yield_now().await;
    }

    pub fn close_input(&mut self) {
        self.input.take();
    }

    pub fn draws(&self) -> usize {
        self.frames.snapshot().len()
    }

    pub fn snapshot(&self) -> Vec<Recorded> {
        self.frames.snapshot()
    }

    pub fn draw_mode(&self, index: usize) -> DrawMode {
        self.frames.snapshot()[index].mode
    }

    pub fn last_frame(&self) -> String {
        self.snapshot()
            .last()
            .map(|frame| frame.text.clone())
            .unwrap_or_default()
    }

    /// Whether any recorded frame contains `needle` (no full snapshot).
    pub fn frames_contain(&self, needle: &str) -> bool {
        self.frames.contains(needle)
    }

    pub fn page(&self, index: usize) -> UiPage {
        self.frames.snapshot()[index].page.clone()
    }

    pub fn last_page(&self) -> Option<UiPage> {
        self.snapshot().last().map(|frame| frame.page.clone())
    }

    pub fn connection(&self, index: usize) -> ResumeStatus {
        self.frames.snapshot()[index].connection.clone()
    }

    pub fn assistant_len(&self, index: usize) -> usize {
        self.frames.snapshot()[index].assistant.len()
    }

    pub fn is_finished(&self) -> bool {
        self.handle.is_finished()
    }

    /// Whether the loop is still running.
    pub fn is_running(&self) -> bool {
        !self.handle.is_finished()
    }

    /// Yields until at least `count` frames have been drawn, advancing time.
    pub async fn run_until_draws(&mut self, count: usize) {
        for _ in 0..20_000 {
            tokio::task::yield_now().await;
            if self.draws() >= count {
                return;
            }
            if self.handle.is_finished() {
                let result = (&mut self.handle).await;
                panic!("the loop finished before drawing {count} frames: {result:?}");
            }
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        panic!("the loop drew {} frames, wanted {count}", self.draws());
    }

    /// Yields until at least one frame has been drawn.
    pub async fn run_until_draw(&mut self) {
        self.run_until_draws(1).await;
    }

    /// Yields until the daemon has received `count` cancel requests.
    pub async fn wait_for_cancels(&self, count: u32) {
        for _ in 0..2_000 {
            if self.daemon.cancel_requests() >= count {
                return;
            }
            tokio::task::yield_now().await;
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        panic!(
            "daemon saw {} cancels, wanted {count}",
            self.daemon.cancel_requests()
        );
    }

    /// Yields without advancing the clock until at least `count` frames exist.
    ///
    /// This is the input-before-gate probe: the loop must draw for a keystroke
    /// on the next scheduler turn, before the 16ms frame gate can expire.
    pub async fn yield_until_draws(&mut self, count: usize) {
        for _ in 0..2_000 {
            tokio::task::yield_now().await;
            if self.draws() >= count {
                return;
            }
        }
        panic!(
            "the loop drew {} frames without advancing, wanted {count}",
            self.draws()
        );
    }

    /// Yields until the loop has applied everything it has and stopped drawing.
    pub async fn run_until_quiet(&mut self) {
        let mut last = self.draws();
        let mut still = 0;
        for _ in 0..20_000 {
            tokio::task::yield_now().await;
            let now = self.draws();
            if now == last {
                still += 1;
                if still >= 200 {
                    return;
                }
            } else {
                last = now;
                still = 0;
            }
        }
        panic!("the loop never went quiet");
    }

    /// Waits until the daemon has `count` turn requests and the draft is empty.
    pub async fn wait_for_text_turn(&mut self, count: usize) {
        self.wait_until("the submitted text turn", |frames, daemon| {
            daemon.turn_requests().len() == count
                && frames.last().is_some_and(|frame| frame.draft.is_empty())
        })
        .await;
    }

    /// Waits until a frame reports `Reconnecting`.
    pub async fn wait_for_reconnect(&mut self) {
        self.wait_until("a reconnecting frame", |frames, _| {
            frames
                .iter()
                .any(|frame| matches!(frame.connection, ResumeStatus::Reconnecting { .. }))
        })
        .await;
    }

    /// Waits until the top bar shows both deployment counts.
    pub async fn wait_for_top_bar_counts(&mut self) {
        self.wait_until("the top bar counts", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("[MCP]") && frame.text.contains("[Skill]"))
        })
        .await;
    }

    /// Advances the paused clock one second at a time so every deadline runs.
    pub async fn advance_seconds(&mut self, seconds: u64) {
        for _ in 0..seconds {
            tokio::time::advance(Duration::from_secs(1)).await;
            self.run_until_quiet().await;
        }
    }

    /// Yields and advances the clock until `predicate` observes the condition.
    pub async fn wait_until(
        &mut self,
        what: &str,
        mut predicate: impl FnMut(&[Recorded], &FakeDaemon) -> bool,
    ) {
        for _ in 0..40_000 {
            // A real loop has several tasks (driver, forwarder, UI). Give them
            // a few scheduler turns to drain work before the next clock step so
            // a scripted backlog cannot outrun its consumer.
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            let frames = self.frames.snapshot();
            if predicate(&frames, &self.daemon) {
                return;
            }
            tokio::time::advance(Duration::from_millis(10)).await;
        }
        let last = self
            .frames
            .snapshot()
            .last()
            .map(|frame| frame.text.clone())
            .unwrap_or_else(|| "<no frames>".to_string());
        panic!("timed out waiting for {what}; last frame:\n{last}");
    }

    /// Closes the input channel and returns the loop's exit code.
    pub async fn finish(&mut self) -> u8 {
        self.close_input();
        match tokio::time::timeout(Duration::from_secs(5), &mut self.handle).await {
            Ok(Ok(Ok(code))) => code,
            Ok(Ok(Err(error))) => panic!("the loop failed: {error}"),
            Ok(Err(error)) => panic!("the loop task panicked: {error}"),
            Err(_) => panic!("the loop did not exit"),
        }
    }

    /// Waits for the loop to exit on its own and returns its exit code.
    pub async fn wait_exit(&mut self) -> u8 {
        match tokio::time::timeout(Duration::from_secs(5), &mut self.handle).await {
            Ok(Ok(Ok(code))) => code,
            Ok(Ok(Err(error))) => panic!("the loop failed: {error}"),
            Ok(Err(error)) => panic!("the loop task panicked: {error}"),
            Err(_) => panic!("the loop did not exit"),
        }
    }
}
