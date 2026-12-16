//! The interactive event loop (spec 60.1).
//!
//! One loop owns the view state, the projection, the local event queue, the
//! session command actor, and every watch. It never borrows the client: input
//! and notices flow through channels, so rendering never blocks on a request.
//!
//! The loop has two phases. `Starting` drives [`session::start`] and records its
//! progress as a status note; keystrokes that arrive before the session is ready
//! are deferred rather than dropped. `Running` is one `tokio::select!` over
//! input, queued events, the status watch, the replay watch, session notices,
//! and the frame deadline.
//!
//! Input always wins: it draws a full frame immediately, ignoring the 16ms
//! gate. Queue batches only set the dirty flag, so a burst coalesces into one
//! frame; a paste outcome is drawn as soon as it is applied, and a catch-up
//! pass draws any visible notice it drains, so a busy queue cannot hide either
//! (p186 §1.2). The frame deadline comes from [`RedrawState::deadline`], and
//! the whole scheduling path uses `tokio::time::Instant`. A dirty frame keeps
//! its gate in
//! every connection state; once a [`ReconnectEpisode`] passes
//! [`SLOW_RECONNECT_AFTER`], the reconnect draws one `StatusOnly` heartbeat
//! every [`redraw::SLOW_RECONNECT_FRAME`] and nothing else.

use std::collections::BTreeSet;
use std::io::Stdout;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crossterm::event::{
    KeyCode, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::backend::CrosstermBackend;
use rsia_client::{ReplayWindow, ResumeStatus};
use rsia_protocol::{
    AddDirParams, ApprovalDecision, ApprovalGrantScope, ApprovalId, ClientId, ConfigApplyParams,
    ConfigModelsParams, ContentBlock, Cursor, Disposition, EffortSourceView, EventKind, MessageId,
    MessageRole, MessageSource, ModelCatalogView, ModelSourceView, NotificationEnvelope, Page,
    SessionEffortParams, SessionEffortView, SessionId, SessionMessage, SessionModelParams,
    SessionModelView, TurnEndReason, WorkspaceTrust, WriteAuthorizationAction,
    WriteAuthorizationLifetime,
};
use rsia_ui_model::{DEFAULT_CAP, EXPANDED_CAP, UiPage, merge_older};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant as TokioInstant;

use crate::input::{
    Editor, EditorOutcome, InputEvent, handle_editor_key, handle_editor_key_with_layout, is_ctrl_c,
};
use crate::keymap::{
    ViewEffect, apply_view_action, chord_for, context, ends_a_layer, leaves_a_layer,
};
use crate::projection::{Projection, Step};
use crate::redraw::{ReconnectEpisode, RedrawState, SLOW_RECONNECT_AFTER, spinner_frame};
use crate::session::{
    OpenedSession, PAGE_OLDER_LIMIT, PAGE_PREFETCH_LIMIT, PageFetch, SessionError, SessionFactory,
    Startup, StartupEvent, start,
};
use crate::session_command::{
    PRODUCER, PageLoad, SessionCommandSender, SessionNotice, SubmitDecision, fresh_key,
    now_timestamp, spawn_session, submit_decision,
};
use crate::shell;
use crate::state::{
    DetailLevel, EffortCandidates, NoteKind, QueuedSubmit, SessionRef, TuiState, UiMode,
};
use crate::stream::{BATCH_BUDGET, EventQueue};
use crate::terminal::{
    DrawMode, ExitWatchdog, TerminalSession, install_panic_hook, restore_terminal,
};
use crate::view::geometry::{last_max_transcript_scroll, max_scroll, with_last_frame_geometry};
use crate::view::{
    FrameGeometry, LocalCard, ModelPickerState, PanelState, SessionPickerState, WriteAuthChoice,
};
use rsia_keymap::{Action, ApprovalKey, CopyKey, EscapeStep, KeyChord, resolve_in};

use crate::activation::ActivationGuard;
use crate::approval::{
    APPROVAL_CLOSE_GUARD, ApprovalFocus, ApprovalPresentation, ApprovalPress, can_remember,
    can_remember_session,
};
use crate::command::{
    CommandEffect, CommandModel, OwnedCommand, SessionTarget, decode_session_page,
    effort_picker_data, execute, session_list_params, skill_prompt,
};
use crate::completion;
use crate::copy::{
    Clipboard, CopyFormat, CopyMode, CopyOutcome, ScrollDirection, SelectionPoint, extract_text,
    line_span, note_for, point_at, point_for_row, word_span,
};
use crate::history::PromptHistory;
use crate::model_switch::{DefaultModelWriter, model_switch_failure_note};
use crate::newline::NewlineSupport;
use crate::notification::{ApprovalNotifier, backend_from_env, observe_envelope};
use crate::paste::{ClipboardReader, OsClipboardReader, PasteOutcome, PasteResult};
use crate::theme::{self, BackgroundProbe, Environment, ResolvedTheme, ThemeMode, ThemeSource};

/// The bounded input channel between the terminal reader and the loop.
const INPUT_CAPACITY: usize = 256;
/// How long the terminal reader waits for one event before it re-checks that
/// the loop still wants input.
///
/// `crossterm::event::read` blocks until a key or mouse event arrives, so a
/// bare read leaves the blocking thread parked after the loop exits. The
/// runtime blocking pool joins its workers when the runtime drops, so the
/// process hung after `/quit` until the next keystroke woke the reader.
const READER_POLL: Duration = Duration::from_millis(100);
/// How long shutdown waits for the actor to acknowledge a close.
///
/// Twice the factory's 250ms `close_timeout`; a timeout is not an error and
/// must never block process exit.
const CLOSE_ACK_TIMEOUT: Duration = Duration::from_millis(500);
/// A second Ctrl-C within this window exits instead of cancelling again.
const CANCEL_EXIT_WINDOW: Duration = Duration::from_secs(2);
/// The note shown while an unsupported page endpoint forces a replay from one.
const FALLBACK_NOTE: &str = "first page unavailable";
/// The note and picker row shown after a failed next-page request.
const LOAD_MORE_FAILED_NOTE: &str = "load more failed";
/// How long a copy status note stays before the loop clears it.
const COPY_NOTE_LIFETIME: Duration = Duration::from_secs(2);
/// The note shown when a selection extracts to no text.
const SELECTION_EMPTY_NOTE: &str = "Selection is empty";

/// Why the interactive loop could not run.
#[derive(Debug, thiserror::Error)]
pub enum TuiError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Session(#[from] SessionError),
    /// Headless callers must supply their own driver through [`run_with`].
    #[error("headless mode needs a driver: call run_with with a Frontend")]
    HeadlessNeedsDriver,
    /// The startup connection failed before a session opened.
    #[error("{0}")]
    StartupFailed(String),
}

/// Everything the loop needs before it can open a session.
pub struct RunOptions {
    pub startup: Startup,
    pub mode: UiMode,
    /// The clipboard destination; `None` selects the native backend.
    ///
    /// Tests inject [`Clipboard::discard`] so they never touch the OS
    /// clipboard (spec 60.13 §3.7).
    pub clipboard: Option<Clipboard>,
    /// Whether the terminal reports `Repeat` and `Release` events. `run` sets
    /// it from the keyboard-enhancement probe; headless callers set it
    /// themselves (spec 60.15 §3.5).
    pub releases_reported: bool,
    /// The writer that prepares a default-pair switch; `None` disables the
    /// persist step and reports `model switch unavailable` (spec 60.17).
    pub default_model_writer: Option<Arc<dyn DefaultModelWriter>>,
    /// The clipboard read seam for attachment paste; `None` selects the OS
    /// reader. Tests inject a fake so they never touch the pasteboard
    /// (spec 70.1 §6).
    pub paste_reader: Option<Arc<dyn ClipboardReader>>,
    /// The explicit palette choice; `None` leaves it to environment, detection,
    /// and the configured `tui.theme`.
    pub theme: Option<ThemeMode>,
    /// The background probe; `None` lets startup build the platform probe.
    pub theme_probe: Option<Arc<dyn BackgroundProbe>>,
    /// Headless tests inject a clean environment; `None` reads the process env.
    pub theme_environment: Option<Environment>,
}

/// The output surface the loop draws into.
///
/// `draw` renders the whole frame content in the requested mode; a terminal
/// frontend patches only the status and composer status rows for
/// [`DrawMode::StatusOnly`].
pub trait Frontend {
    /// Draws one frame of `state`.
    fn draw(&mut self, state: &TuiState, mode: DrawMode) -> Result<(), TuiError>;
}

/// Chooses the frame mode from input priority and reconnect age.
///
/// Input always draws a full frame, even during a slow reconnect: the user's
/// keystroke must be visible immediately. Without input, a reconnect at or
/// beyond [`SLOW_RECONNECT_AFTER`] only patches the status and composer status rows.
#[must_use]
pub fn draw_mode(input_priority: bool, reconnect_age: Option<Duration>) -> DrawMode {
    if input_priority {
        return DrawMode::Full;
    }
    match reconnect_age {
        Some(age) if age >= SLOW_RECONNECT_AFTER => DrawMode::StatusOnly,
        _ => DrawMode::Full,
    }
}

/// Runs the interactive terminal loop.
///
/// `Terminal` installs the panic restore, starts the exit watchdog, enters the
/// alternate screen, and forwards crossterm events into the loop. `Headless`
/// has no driver: callers use [`run_with`] with their own [`Frontend`].
pub async fn run(mut options: RunOptions) -> Result<u8, TuiError> {
    match options.mode {
        UiMode::Headless { .. } => Err(TuiError::HeadlessNeedsDriver),
        UiMode::Terminal => {
            install_panic_hook(restore_terminal);
            let watchdog = ExitWatchdog::spawn();
            // The probe blocks for up to 2 s on a terminal that never answers.
            // Run it off the async worker and before the alternate screen so a
            // slow terminal does not show a blank UI while it waits.
            let enhanced =
                tokio::task::spawn_blocking(crossterm::terminal::supports_keyboard_enhancement)
                    .await
                    .ok()
                    .and_then(|result| result.ok())
                    .unwrap_or(false);
            options.releases_reported = enhanced;
            let resolved = resolve_and_install(
                options.theme,
                options.theme_probe.clone(),
                options.theme_environment.clone(),
                true,
            )
            .await;
            let frontend = TerminalFrontend::enter(enhanced)?;
            let newline = NewlineSupport::from_probe(enhanced);
            let (input_tx, input_rx) = mpsc::channel(INPUT_CAPACITY);
            spawn_terminal_reader(input_tx, watchdog.clone());
            run_loop(
                options,
                frontend,
                input_rx,
                Some(&watchdog),
                None,
                newline,
                Some(resolved),
            )
            .await
        }
    }
}

/// Resolve the startup theme once from `options` and install it.
///
/// The terminal path allows the platform probe; a headless caller passes
/// `false` but still gets any explicitly injected probe.
async fn resolve_and_install(
    theme: Option<ThemeMode>,
    probe: Option<Arc<dyn BackgroundProbe>>,
    environment: Option<Environment>,
    allow_platform_probe: bool,
) -> ResolvedTheme {
    let environment = environment.unwrap_or_else(theme::detect::environment);
    let resolved =
        theme::detect::resolve_startup(&environment, theme, probe, allow_platform_probe).await;
    theme::install_startup(&resolved);
    resolved
}

/// Runs the loop against a caller-supplied frontend and input stream.
pub async fn run_with<F: Frontend>(
    options: RunOptions,
    frontend: F,
    input: mpsc::Receiver<InputEvent>,
) -> Result<u8, TuiError> {
    run_loop(
        options,
        frontend,
        input,
        None,
        None,
        NewlineSupport::ShiftEnter,
        None,
    )
    .await
}

/// Runs the loop against a caller-owned [`EventQueue`].
///
/// This is the same loop as [`run_with`]; only the envelope source is supplied
/// by the caller instead of [`EventQueue::spawn`]. It exists for embedded
/// callers and tests that already own the queue (for example a pre-filled
/// backlog), and it keeps the batching, catch-up note, and input priority
/// behavior identical.
pub async fn run_with_queue<F: Frontend>(
    options: RunOptions,
    frontend: F,
    input: mpsc::Receiver<InputEvent>,
    queue: EventQueue,
) -> Result<u8, TuiError> {
    run_loop(
        options,
        frontend,
        input,
        None,
        Some(queue),
        NewlineSupport::ShiftEnter,
        None,
    )
    .await
}

/// The shared loop behind [`run`] and [`run_with`].
async fn run_loop<F: Frontend>(
    options: RunOptions,
    mut frontend: F,
    mut input: mpsc::Receiver<InputEvent>,
    watchdog: Option<&ExitWatchdog>,
    mut queue: Option<EventQueue>,
    newline: NewlineSupport,
    startup_theme: Option<ResolvedTheme>,
) -> Result<u8, TuiError> {
    // A real terminal resolved and installed its theme before entering the
    // screen. A headless caller has no screen yet: resolve here with the same
    // precedence but never construct the platform probe.
    if startup_theme.is_none() {
        resolve_and_install(
            options.theme,
            options.theme_probe.clone(),
            options.theme_environment.clone(),
            false,
        )
        .await;
    }
    // A real terminal shows its first frame as soon as the session is ready;
    // headless drivers draw only when there is something new to show.
    let draw_initial = matches!(options.mode, UiMode::Terminal);
    let RunOptions {
        startup,
        mode: _,
        clipboard,
        releases_reported,
        default_model_writer,
        paste_reader,
        theme: _,
        theme_probe: _,
        theme_environment: _,
    } = options;
    let clipboard = clipboard.unwrap_or_else(Clipboard::native);
    let clipboard_reader = paste_reader.unwrap_or_else(|| Arc::new(OsClipboardReader));
    let (paste_outbox, mut paste_inbox) = mpsc::unbounded_channel::<PasteOutcome>();
    let factory = startup.factory.clone();
    let (startup_tx, mut startup_rx) = mpsc::channel(16);
    let (cancel_tx, cancel_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = start(startup, startup_tx, cancel_rx).await;
    });

    // -- Phase::Starting ---------------------------------------------------
    let mut note: Option<String> = None;
    let mut deferred: Vec<InputEvent> = Vec::new();
    // Set by `Ready` when the configured theme changed the palette, so the
    // first running frame is a full repaint under the new colours. Every other
    // way out of the startup loop returns, so this is assigned exactly once.
    let config_theme_changed;
    let mut running = loop {
        tokio::select! {
            biased;
            event = input.recv() => {
                match event {
                    None => {
                        // Nobody can drive the UI any more; cancel startup so
                        // it does not keep a transport alive.
                        let _ = cancel_tx.send(true);
                        return Ok(0);
                    }
                    Some(InputEvent::Key(key)) if is_ctrl_c(key) => {
                        let _ = cancel_tx.send(true);
                        return Ok(0);
                    }
                    Some(event) => {
                        deferred.push(event);
                        // A real terminal must show something while the page
                        // retries are running, and a keystroke deserves
                        // immediate feedback.
                        if draw_initial {
                            draw_startup(&mut frontend, note.as_deref())?;
                        }
                    }
                }
            }
            event = startup_rx.recv() => {
                match event {
                    Some(StartupEvent::Loading { attempt, next_delay }) => {
                        note = Some(format!(
                            "loading page: attempt {attempt} in {}",
                            human_delay(next_delay)
                        ));
                        if draw_initial {
                            draw_startup(&mut frontend, note.as_deref())?;
                        }
                    }
                    Some(StartupEvent::PageUnavailable) => {
                        note = Some(FALLBACK_NOTE.to_string());
                        if draw_initial {
                            draw_startup(&mut frontend, note.as_deref())?;
                        }
                    }
                    Some(StartupEvent::Ready(opened)) => {
                        // `Ready` always reports the configured switch; `None`
                        // is the session-switch shape, which `rebind` ignores.
                        let notifications =
                            opened.notifications.unwrap_or(true) && draw_initial;
                        let configured = opened.theme;
                        let changed = theme::apply_config(configured);
                        let mut running = Running::from_opened(
                            opened,
                            factory,
                            LoopInputs {
                                note: note.take(),
                                queue: queue.take(),
                                clipboard,
                                releases_reported,
                                default_model_writer,
                                paste_outbox: paste_outbox.clone(),
                                clipboard_reader: clipboard_reader.clone(),
                                notifications,
                            },
                        );
                        if let Some(notice) = newline.notice() {
                            running.state.show_note(NoteKind::Info, notice);
                        }
                        config_theme_changed = changed;
                        break running;
                    }
                    Some(StartupEvent::Failed(reason)) => {
                        return Err(TuiError::StartupFailed(reason));
                    }
                    None => {
                        return Err(TuiError::StartupFailed(
                            "startup task ended".to_string(),
                        ));
                    }
                }
            }
        }
    };

    // Input that arrived before the session was ready is applied in order, so
    // a keystroke typed during startup is never silently dropped. It goes
    // through the same async handler as live input so an early command runs.
    for event in deferred {
        match handle_input_now(&mut frontend, &mut running, event, watchdog).await? {
            InputOutcome::Continue => {}
            InputOutcome::Redraw => {}
            // The newly bound actor already owns fresh watches; the phase
            // variables below do not exist yet.
            InputOutcome::Rebind => {}
            InputOutcome::Exit(code) => return Ok(code),
            InputOutcome::Restart => match restart_session(&mut running).await {
                Ok(()) => draw_now(
                    &mut frontend,
                    &mut running,
                    DrawMode::Full,
                    TokioInstant::now(),
                )?,
                Err(reason) => {
                    mark_failed(&mut running, reason);
                    draw_now(
                        &mut frontend,
                        &mut running,
                        DrawMode::Full,
                        TokioInstant::now(),
                    )?;
                    shutdown(&running.sender).await;
                    return Ok(1);
                }
            },
        }
    }

    // The one-time local startup prompt opens only now, after any keystroke
    // already typed during startup has been applied, so the prompt never
    // swallows it. A terminal too small for the panel leaves trust unchanged.
    let trust_prompt_opened = match running.pending_trust_prompt.take() {
        Some(trust) => {
            let workspace = running.state.session.workspace_id.to_string();
            running.state.show_trust_prompt(&workspace, trust)
        }
        None => false,
    };

    // -- Phase::Running ----------------------------------------------------
    // A deferred batch may have drawn its own frames; a missing initial frame
    // is worse than a duplicate, so the terminal always gets one.
    // A state other than `Attached` at startup carries a note the user must
    // see, so headless callers draw this first frame too.
    let mut dirty = draw_initial
        || config_theme_changed
        || trust_prompt_opened
        || !matches!(running.state.connection, ResumeStatus::Attached);
    let mut queue_open = true;
    let mut status_open = true;
    let mut replay_open = true;
    let mut notices_open = true;

    loop {
        // The terminal reader force-exits on a Ctrl-C inside the cancel window
        // without consulting the loop, so its approval and selection flags
        // must follow the view even when no input arrives. A live selection
        // makes Ctrl-C a copy, so the reader must leave that key to the loop.
        if let Some(watchdog) = watchdog {
            watchdog.set_approval_open(running.state.page.facts.pending_interaction.is_some());
            watchdog.set_selection_open(running.state.copy.has_selection());
        }
        // A replay window published before `begin_full_replay` is not lost: the
        // watch is re-read every iteration. `replayed_through == 0` never arms
        // a replay, and a late window that is already covered finishes one.
        running.sync_replay_window();
        running.sync_derived();
        running.request_page_loads();

        let now = TokioInstant::now();
        let busy = running.projection.replay_active() || running.queue.catching_up();
        let animated = page_animated(&running.state);
        let reconnect = running.reconnect.as_ref();
        let deadline = running
            .redraw
            .deadline(now, dirty, busy, animated, reconnect);
        let view_sleep = deadline.map(|deadline| deadline.saturating_duration_since(now));
        let note_sleep = running
            .state
            .note_deadline()
            .map(|at| at.saturating_duration_since(now));
        // The edge autoscroll's deadline shares the loop's clock, so a busy
        // turn's faster deadlines cannot shorten its 50ms cadence.
        let autoscroll_sleep = running
            .state
            .copy
            .autoscroll_deadline()
            .map(|deadline| deadline.saturating_duration_since(now));
        let sleep_for = [view_sleep, note_sleep, autoscroll_sleep]
            .into_iter()
            .flatten()
            .min();

        tokio::select! {
            biased;
            event = input.recv() => {
                match event {
                    None => {
                        shutdown(&running.sender).await;
                        return Ok(0);
                    }
                    Some(event) => {
                        match handle_input_now(
                            &mut frontend,
                            &mut running,
                            event,
                            watchdog,
                        )
                        .await?
                        {
                            InputOutcome::Continue => dirty = false,
                            InputOutcome::Redraw => dirty = true,
                            InputOutcome::Exit(code) => return Ok(code),
                            InputOutcome::Restart => {
                                // The restarted actor owns fresh watches and gate.
                                queue_open = true;
                                status_open = true;
                                replay_open = true;
                                notices_open = true;
                                if let Some(code) =
                                    restart_now(&mut frontend, &mut running).await?
                                {
                                    return Ok(code);
                                }
                                dirty = false;
                            }
                            InputOutcome::Rebind => {
                                // The switched actor owns fresh watches; re-poll
                                // all of them instead of touching the old ones.
                                queue_open = true;
                                status_open = true;
                                replay_open = true;
                                notices_open = true;
                                dirty = false;
                            }
                        }
                    }
                }
            }
            outcome = paste_inbox.recv() => {
                // A background clipboard read finished; apply it like any
                // other input (spec 70.1 §4). `None` means the loop is
                // shutting down and the sender went away with it.
                if let Some(outcome) = outcome {
                    let changed =
                        apply_paste_result(&mut running, outcome.explicit, outcome.result);
                    if changed {
                        // Show the paste outcome now: a mixed paste writes the
                        // rejection note synchronously while the upload notice
                        // arrives asynchronously. Without this frame the single
                        // note slot can lose the rejection unread (p186 §1.2).
                        draw_now(
                            &mut frontend,
                            &mut running,
                            DrawMode::Full,
                            TokioInstant::now(),
                        )?;
                        dirty = false;
                    }
                }
            }
            batch = running.queue.next_batch(), if queue_open => {
                match batch {
                    None => {
                        queue_open = false;
                        running
                            .state
                            .show_note(NoteKind::Info, "event stream closed");
                        refresh_catching_up(&mut running);
                        dirty = true;
                    }
                    Some(batch) => {
                        let (mut finished, mut catching_up) =
                            apply_batch(&mut running, &batch);
                        // Catch up a burst, but never outside the loop for
                        // longer than one batch budget: Esc and Ctrl-C must
                        // stay responsive during a sustained replay.
                        let started = std::time::Instant::now();
                        let mut idle_turns = 0;
                        let mut stop_catch_up = false;
                        let mut drew_in_pass = false;
                        while started.elapsed() < BATCH_BUDGET && idle_turns < 4 {
                            // Poll every pending input event before another
                            // batch: a key must draw even when the queue never
                            // empties during the catch-up budget.
                            loop {
                                match input.try_recv() {
                                    Ok(event) => {
                                        match handle_input_now(
                                            &mut frontend,
                                            &mut running,
                                            event,
                                            watchdog,
                                        )
                                        .await?
                                        {
                                            InputOutcome::Continue => {
                                                // The input already drew a full
                                                // frame; this branch marks the
                                                // gate dirty again below.
                                            }
                                            InputOutcome::Redraw => {}
                                            InputOutcome::Exit(code) => return Ok(code),
                                            InputOutcome::Restart => {
                                                // The restarted actor owns fresh
                                                // watches and gate.
                                                queue_open = true;
                                                status_open = true;
                                                replay_open = true;
                                                notices_open = true;
                                                if let Some(code) = restart_now(
                                                    &mut frontend,
                                                    &mut running,
                                                )
                                                .await?
                                                {
                                                    return Ok(code);
                                                }
                                                stop_catch_up = true;
                                                break;
                                            }
                                            InputOutcome::Rebind => {
                                                // The new actor owns fresh
                                                // watches; stop the catch-up and
                                                // let the outer loop re-poll.
                                                queue_open = true;
                                                status_open = true;
                                                replay_open = true;
                                                notices_open = true;
                                                stop_catch_up = true;
                                                break;
                                            }
                                        }
                                    }
                                    Err(mpsc::error::TryRecvError::Empty) => break,
                                    Err(mpsc::error::TryRecvError::Disconnected) => {
                                        shutdown(&running.sender).await;
                                        return Ok(0);
                                    }
                                }
                            }
                            if stop_catch_up {
                                break;
                            }
                            // A continuously ready queue must not starve the
                            // notices arm: poll it here and show anything
                            // visible before the next batch overwrites the
                            // single note slot (p186 §1.2).
                            let drained =
                                try_drain_notices(&mut running.notices, &mut notices_open);
                            let mut notices_redraw =
                                apply_notices(&mut running, drained.notices);
                            if drained.closed {
                                // Apply buffered notices first: the close note
                                // must be the last write so it stays visible.
                                notices_redraw |= report_notices_closed(&mut running);
                            }
                            if notices_redraw {
                                draw_now(
                                    &mut frontend,
                                    &mut running,
                                    DrawMode::Full,
                                    TokioInstant::now(),
                                )?;
                                drew_in_pass = true;
                            }
                            if running.queue.depth() == 0 {
                                // The forwarder may still be moving the tail of
                                // a burst into the local queue. Give it a few
                                // scheduler turns before declaring the burst
                                // drained.
                                tokio::task::yield_now().await;
                                idle_turns += 1;
                                continue;
                            }
                            idle_turns = 0;
                            match running.queue.next_batch().await {
                                Some(more) => {
                                    let (more_finished, more_catching_up) =
                                        apply_batch(&mut running, &more);
                                    finished |= more_finished;
                                    catching_up |= more_catching_up;
                                    drew_in_pass = false;
                                }
                                None => {
                                    queue_open = false;
                                    break;
                                }
                            }
                            // Never monopolize the scheduler while catching
                            // up: an input event must be polled between two
                            // batches even when the queue never empties.
                            tokio::task::yield_now().await;
                        }
                        if finished {
                            clear_fallback_note(&mut running);
                        }
                        // The catch-up note must be visible at least once: the
                        // loop otherwise keeps draining batches until the queue
                        // empties, and the gate would only draw after the note
                        // was already cleared.
                        if catching_up && !drew_in_pass {
                            draw_now(
                                &mut frontend,
                                &mut running,
                                DrawMode::Full,
                                TokioInstant::now(),
                            )?;
                        }
                        dirty = true;
                    }
                }
            }
            changed = running.status.changed(), if status_open => {
                match changed {
                    Ok(()) => {
                        let status = running.status.borrow().clone();
                        running.observe_status(status);
                        // An `/effort` stage entry that happened while the
                        // session was not attached gets its one query now.
                        running.sync_effort_candidates();
                        clear_fallback_note(&mut running);
                        dirty = true;
                    }
                    Err(_) => {
                        status_open = false;
                        running
                            .state
                            .show_note(NoteKind::Info, "status stream closed");
                        dirty = true;
                    }
                }
            }
            changed = running.replay.changed(), if replay_open => {
                if changed.is_err() {
                    // The watch is gone; stop re-polling it instead of
                    // spinning on an immediately-ready error.
                    replay_open = false;
                }
                dirty = true;
            }
            notice = running.notices.recv(), if notices_open => {
                match notice {
                    None => {
                        notices_open = false;
                        dirty |= report_notices_closed(&mut running);
                    }
                    Some(notice) => {
                        dirty |= apply_notices(&mut running, std::iter::once(notice));
                    }
                }
            }
            reply = wait_effort_candidates(&mut running.effort_candidates_rx),
                if running.effort_candidates_rx.is_some() =>
            {
                // The receiver already fired; it must not be polled again.
                running.effort_candidates_rx = None;
                dirty |= install_effort_candidates(&mut running, reply);
            }
            () = tokio::time::sleep(sleep_for.unwrap_or_default()), if sleep_for.is_some() => {
                let now = TokioInstant::now();
                let mut changed = running.sync_approval_presentation();
                changed |= running.state.expire_note(now);
                // A due edge nudge moves the viewport and the focus together;
                // both are only visible after a full frame. Any other timer
                // (a copy note, a spinner) wakes the loop too, so the nudge
                // waits for its own deadline instead of running on every wake.
                let due = running
                    .state
                    .copy
                    .autoscroll_deadline()
                    .is_some_and(|at| at <= now);
                let scrolled = due
                    && with_last_frame_geometry(|frame| match frame {
                        Some(frame) => {
                            let state = &mut running.state;
                            state.copy.tick_autoscroll(
                                &frame.rows,
                                frame.area,
                                &mut state.transcript_scroll,
                            )
                        }
                        None => {
                            // A status-only frame dropped the snapshot; with no
                            // rows there is nothing to nudge, and an armed
                            // autoscroll would wake the loop forever.
                            running.state.copy.set_autoscroll(None, now);
                            false
                        }
                    });
                if scrolled {
                    draw_now(&mut frontend, &mut running, DrawMode::Full, now)?;
                    dirty = false;
                    continue;
                }
                // A timer that changed the screen still needs a full frame:
                // drawing nothing would leave the stale note or spinner up.
                dirty |= changed;
                // Coalesce: while a local backlog remains, let the queue branch
                // drain it instead of drawing an intermediate frame.
                if running.queue.depth() == 0 {
                    // One select arm runs per iteration, so the values bound at
                    // the top of this iteration are still current here.
                    let slow = running
                        .reconnect
                        .as_ref()
                        .is_some_and(|episode| episode.is_slow(now));
                    // A slow reconnect draws full frames only for `dirty`:
                    // animation and idle deadlines are suppressed, so their
                    // reasons must not turn this wake into a full frame either.
                    let wants_full = dirty || (!slow && (busy || animated));
                    if wants_full {
                        if running.redraw.should_draw(now, true) {
                            draw_now(&mut frontend, &mut running, DrawMode::Full, now)?;
                            dirty = false;
                        }
                    } else if running
                        .reconnect
                        .as_ref()
                        .is_some_and(|episode| running.redraw.slow_frame_due(now, episode))
                    {
                        draw_now(&mut frontend, &mut running, DrawMode::StatusOnly, now)?;
                        running.redraw.mark_slow_frame(now);
                    }
                }
            }
        }
    }
}

/// One submitted turn waiting for its server echo or receipt.
struct PendingSubmit {
    /// The editor line to remove once the daemon confirms the submit.
    recall: String,
    /// The id the client chose; the daemon writes it into the log unchanged.
    message_id: MessageId,
    /// The request was written but its result is unknown.
    unconfirmed: bool,
    /// The replay epoch when the submit was sent.
    window_epoch: u64,
}

/// The note shown while an unconfirmed submit waits for the replay.
const UNCONFIRMED_NOTE: &str = "submit unconfirmed; waiting for replay";

/// The note shown when the session actor's notice channel closes.
const SESSION_CLOSED: &str = "session actor closed";

/// The most notices one catch-up pass applies before yielding to the loop.
///
/// Matches the actor's notice channel capacity, so one pass can never outlast
/// the producer's bound or delay the input poll behind it.
const NOTICE_BATCH_MAX: usize = 64;

/// One staged attachment and the editor marker that references it.
///
/// `marker` is `None` for `/attach` (always carried) and `Some("[image:N]")`
/// for paste-staged attachments, which only ride the turn while the marker
/// text survives in the draft (spec 70.3 §3 rule 2).
struct StagedAttachment {
    marker: Option<String>,
    /// Whether this attachment came from an explicit `@path` or Finder file
    /// list and therefore contributes a turn-scoped read root.
    read_root: bool,
    prepared: rsia_client::attachment::PreparedAttachment,
}

/// Everything `from_opened` needs besides the opened session itself, so the
/// constructor stays under the argument limit (spec 60.2 §5; 61.8 precedent).
struct LoopInputs {
    note: Option<String>,
    queue: Option<EventQueue>,
    clipboard: Clipboard,
    releases_reported: bool,
    default_model_writer: Option<Arc<dyn DefaultModelWriter>>,
    paste_outbox: mpsc::UnboundedSender<PasteOutcome>,
    clipboard_reader: Arc<dyn ClipboardReader>,
    /// Whether this run may write approval notifications: the configured
    /// switch and a real terminal.
    notifications: bool,
}

/// Everything the running phase owns.
struct Running {
    state: TuiState,
    editor: Editor,
    /// Whether a left press started in the composer and has not been released.
    editor_drag: bool,
    projection: Projection,
    queue: EventQueue,
    sender: SessionCommandSender,
    status: watch::Receiver<ResumeStatus>,
    replay: watch::Receiver<Option<ReplayWindow>>,
    notices: mpsc::Receiver<SessionNotice>,
    factory: SessionFactory,
    session_id: rsia_protocol::SessionId,
    /// The client identity command queries send to the daemon.
    client_id: ClientId,
    redraw: RedrawState,
    pending_submit: Option<PendingSubmit>,
    /// The trust the local startup prompt still owes, opened once after the
    /// deferred startup input has been applied.
    pending_trust_prompt: Option<WorkspaceTrust>,
    /// When the current step began; `None` when no step is known.
    step_started_at: Option<TokioInstant>,
    /// The last live `context.built` seq, used to reject duplicate or
    /// out-of-order starts. `None` when the step started at `turn.started` or
    /// at submit.
    step_seq: Option<u64>,
    /// Whether a page reload is already queued on the actor.
    reload_in_flight: bool,
    /// The current reconnect episode, if the session is reconnecting.
    reconnect: Option<ReconnectEpisode>,
    last_cancel: Option<TokioInstant>,
    /// Drops the same chord's second press inside the approval debounce.
    approval_press: ApprovalPress,
    /// An approval decision already sent, until the modal closes.
    approval_in_flight: Option<ApprovalId>,
    /// The approval modal's desktop notification (spec 60.24).
    notifier: ApprovalNotifier<crate::terminal::TerminalWriter>,
    history: PromptHistory,
    /// The animation epoch, advanced by the injectable clock.
    epoch: TokioInstant,
    /// The last replay window already incorporated into the projection.
    last_window: Option<ReplayWindow>,
    /// How many distinct replay windows have been observed.
    window_epoch: u64,
    /// Whether the one background prefetch is still owed.
    prefetch_pending: bool,
    /// Whether a prefetch request is in flight.
    prefetch_in_flight: bool,
    /// Whether a page of older history is in flight.
    older_in_flight: bool,
    /// The retention cap: 2000 until the user asks for older history.
    cap: usize,
    /// Whether the daemon advertised `session.ui_page`.
    page_available: bool,
    /// The clipboard destination for every copy this loop performs.
    clipboard: Clipboard,
    /// Whether the terminal reports `Repeat` and `Release` events.
    releases_reported: bool,
    /// The writer that prepares a default-pair switch, when the CLI injected
    /// one. `None` makes activation report `model switch unavailable`.
    default_model_writer: Option<Arc<dyn DefaultModelWriter>>,
    /// The activation guard armed by the last layer exit.
    activation: Option<ActivationGuard>,
    /// Attachments uploaded and waiting for the next message, each with the
    /// editor marker that references it (`None` for `/attach`, which always
    /// carries; spec 70.3 §3).
    pending_attachments: Vec<StagedAttachment>,
    /// The monotonic marker counter for `[image:N]` / `[file:N]` (spec 70.3
    /// §3 rule 1).
    marker_seq: u64,
    /// The prompt stashed while @-mention uploads finish; submitted
    /// automatically once the queue drains (spec 70.3 §3 rule 3).
    pending_mention_prompt: Option<(String, String)>,
    /// Whether the in-flight submit is the @-mention continuation, so the
    /// re-entry does not re-resolve the same tokens.
    mention_submit_in_flight: bool,
    /// Uploads still in flight; a submit waits for them.
    attachments_uploading: usize,
    /// Where finished clipboard reads arrive (spec 70.1 §4).
    paste_outbox: mpsc::UnboundedSender<PasteOutcome>,
    /// The blocking clipboard read seam; production runs it on a blocking
    /// thread, tests inject a fake.
    clipboard_reader: Arc<dyn ClipboardReader>,
    /// The model catalogue the paste gate reads; `None` until the daemon
    /// answers (spec 70.2 §3 rule 4).
    model_catalog: Option<ModelCatalogView>,
    /// The pending one-off `/effort` catalogue reply, read by one loop arm.
    ///
    /// The request is issued from [`Self::sync_effort_candidates`] and the
    /// answer is installed by the loop, so only the loop writes
    /// `state.completion` (spec 60.20.1 §3.3).
    effort_candidates_rx: Option<EffortReply>,
}

/// The one-shot reply of the `/effort` candidate query.
type EffortReply = oneshot::Receiver<Result<serde_json::Value, rsia_client::ClientError>>;

/// Whether the draft's `/effort` argument stage owns the overlay right now.
///
/// Delegates to `completion::effort_mode`, the one rule the overlay reads, so
/// the fetch and the overlay agree on when the stage is open (spec 60.20.1
/// §3.3).
fn in_effort_stage(state: &TuiState) -> bool {
    completion::effort_mode(state).is_some()
}

/// Waits on the pending `/effort` catalogue reply.
///
/// The loop rebuilds this future on every iteration, so it borrows the receiver
/// in place; the arm that fires takes the receiver out of the field.
async fn wait_effort_candidates(
    rx: &mut Option<EffortReply>,
) -> Option<Result<serde_json::Value, rsia_client::ClientError>> {
    rx.as_mut()?.await.ok()
}

/// Applies one `/effort` catalogue answer to the overlay state.
///
/// A late answer that arrives after the argument stage closed is dropped, so it
/// cannot reopen the overlay. A failed or undecodable query leaves the list
/// empty, which keeps the overlay closed and writes no note (spec 60.20.1
/// §3.2, §3.3). Returns whether the candidates were installed.
fn install_effort_candidates(
    running: &mut Running,
    reply: Option<Result<serde_json::Value, rsia_client::ClientError>>,
) -> bool {
    let Some(Ok(value)) = reply else {
        return false;
    };
    if !in_effort_stage(&running.state) {
        return false;
    }
    let Ok(catalog) = serde_json::from_value::<ModelCatalogView>(value) else {
        return false;
    };
    let data = effort_picker_data(&running.state, &catalog);
    running.state.completion.effort = Some(EffortCandidates {
        levels: data.levels,
        current: data.current,
    });
    true
}

/// Advances the reconnect episode across one status update.
///
/// `Reconnecting` starts one; `Connecting` keeps it, so a retry sequence never
/// restarts the clock; `Attached`, `Failed`, and `Closed` end it (spec 140
/// §2.1).
fn next_episode(
    current: Option<ReconnectEpisode>,
    status: &ResumeStatus,
    now: TokioInstant,
) -> Option<ReconnectEpisode> {
    match status {
        ResumeStatus::Reconnecting { .. } => {
            current.or_else(|| Some(ReconnectEpisode::started_at(now)))
        }
        ResumeStatus::Connecting => current,
        ResumeStatus::Attached | ResumeStatus::Failed { .. } | ResumeStatus::Closed => None,
    }
}

impl Running {
    /// Arms the guard for the chord that just left the focused layer.
    fn arm_activation(&mut self, chord: KeyChord, now: TokioInstant) {
        self.activation = Some(ActivationGuard::arm(chord, now, self.releases_reported));
    }

    /// Lets the guard see one event and drops the guard once it is inactive.
    fn consume_activation(
        &mut self,
        chord: KeyChord,
        kind: KeyEventKind,
        now: TokioInstant,
    ) -> bool {
        let (consumed, active) = match self.activation.as_mut() {
            Some(guard) => (guard.consume(chord, kind, now), guard.is_active()),
            None => (false, false),
        };
        if !active {
            self.activation = None;
        }
        consumed
    }

    /// Mirrors the editor's draft and cursor into the render input.
    ///
    /// Every mutation goes through this one helper, so a path cannot update the
    /// text and leave a stale cursor behind (spec 60.3 §3.4).
    fn sync_draft(&mut self) {
        let changed = self.state.draft.as_str() != self.editor.text();
        self.state.draft = self.editor.text().to_string();
        self.state.draft_cursor = self.editor.cursor_chars();
        self.state.draft_selection = self.editor.selection_range();
        if changed {
            // A changed draft means a different candidate list (spec 61.5
            // §3.4 rule 5); cursor movement keeps the selection.
            self.state.completion.selected = 0;
            self.state.completion.window_start = 0;
        }
        self.sync_effort_candidates();
    }

    /// Keeps the `/effort` argument candidates in step with the draft.
    ///
    /// Entering the argument stage fetches the catalogue once, guarded by the
    /// pending reply; leaving it drops whatever was
    /// stored, so the next entry refetches instead of serving a stale list
    /// (spec 60.20.1 §3.3). A failed or unattached query is silent: the
    /// overlay simply stays closed (spec 60.20.1 §3.2).
    fn sync_effort_candidates(&mut self) {
        if !in_effort_stage(&self.state) {
            self.state.completion.effort = None;
            // A reply that outlives its stage must not resurrect the list.
            self.effort_candidates_rx = None;
            return;
        }
        if self.state.completion.effort.is_some()
            || self.effort_candidates_rx.is_some()
            || !matches!(self.state.connection, ResumeStatus::Attached)
        {
            return;
        }
        let Ok(params) = serde_json::to_value(ConfigModelsParams {
            agent_id: self.state.session.agent_id.clone(),
        }) else {
            return;
        };
        self.effort_candidates_rx = Some(self.sender.request("config.models", params, None));
    }

    /// Mirrors loop-owned flags into the render input.
    fn sync_derived(&mut self) {
        self.state.pending_submit = self.pending_submit.is_some();
        self.state.replay_active = self.projection.replay_active();
        self.state.replay = self.projection.replay_mirror();
        if let Some(started) = self.step_started_at {
            self.state.step_elapsed = Some(TokioInstant::now().saturating_duration_since(started));
        }
    }

    /// Writes the one derived approval snapshot the renderer reads.
    ///
    /// A new or changed pending approval resets the focus, and a focus that
    /// points at an option the daemon did not offer falls back to `allow once`.
    /// Call this after every focus move and every page change (spec 60.16
    /// §3.1, §3.6).
    ///
    /// Returns whether the visible presentation changed; the timer path uses it
    /// to mark the next frame dirty, while the input path redraws anyway.
    fn sync_approval_presentation(&mut self) -> bool {
        let before = (self.state.approval.focus, self.state.approval.focus_for);
        let pending_id = self
            .state
            .page
            .facts
            .pending_interaction
            .as_ref()
            .and_then(|interaction| ApprovalId::parse(&interaction.id).ok());
        if self.state.approval.focus_for != pending_id {
            self.state.approval.focus = ApprovalFocus::default();
            self.state.approval.focus_for = pending_id;
            // A new approval is a new decision; the previous modal's chord
            // debounce must not swallow its first press.
            self.approval_press = ApprovalPress::default();
        }
        self.state.approval.focus = self
            .state
            .approval
            .focus
            .available(self.project_available(), self.session_available());
        before != (self.state.approval.focus, self.state.approval.focus_for)
    }

    /// Whether the pending interaction offers a project rule.
    fn project_available(&self) -> bool {
        self.state
            .page
            .facts
            .pending_interaction
            .as_ref()
            .is_some_and(can_remember)
    }

    /// Whether the pending interaction offers a session rule.
    fn session_available(&self) -> bool {
        self.state
            .page
            .facts
            .pending_interaction
            .as_ref()
            .is_some_and(can_remember_session)
    }

    /// Sends one decision, then guards the chord that produced it.
    ///
    /// The guard is the approval close guard, not the generic one-second layer
    /// guard, and it belongs here because only a branch that really sends may
    /// arm it (spec 60.16 §3.3).
    fn send_approval(
        &mut self,
        id: ApprovalId,
        decision: ApprovalDecision,
        grant: Option<ApprovalGrantScope>,
        chord: Option<KeyChord>,
    ) {
        self.sender.respond_approval(id, decision, grant);
        self.approval_in_flight = Some(id);
        if let Some(chord) = chord {
            self.activation = Some(ActivationGuard::arm_for(
                chord,
                TokioInstant::now(),
                self.releases_reported,
                APPROVAL_CLOSE_GUARD,
            ));
        }
    }

    /// Starts the step clock, with `tokens` known only when the step is.
    fn start_step(&mut self, started_at: TokioInstant, tokens: Option<u64>) {
        self.step_started_at = Some(started_at);
        self.state.step_output_tokens = tokens;
        self.state.step_elapsed = Some(Duration::ZERO);
    }

    /// Starts a new step at the given `context.built` sequence.
    fn begin_step(&mut self, seq: u64) {
        if self.step_seq.is_some_and(|previous| seq <= previous) {
            return;
        }
        self.step_seq = Some(seq);
        self.start_step(TokioInstant::now(), Some(0));
    }

    /// Forgets the current step (turn end or reconnect).
    fn reset_step(&mut self) {
        self.step_started_at = None;
        self.step_seq = None;
        self.state.step_output_tokens = None;
        self.state.step_elapsed = None;
    }

    fn from_opened(opened: OpenedSession, factory: SessionFactory, inputs: LoopInputs) -> Self {
        let LoopInputs {
            note,
            queue,
            clipboard,
            releases_reported,
            default_model_writer,
            paste_outbox,
            clipboard_reader,
            notifications,
        } = inputs;
        let OpenedSession {
            session_id,
            client_id,
            page,
            client,
            events,
            page_available,
            replayed_from_one,
            keybindings,
            theme: _,
            notifications: _,
            workspace_trust,
        } = opened;
        let agent_id = page.agent_id.clone();
        // Both watches are subscribed before the client moves into the actor.
        let status = client.watch_status();
        let replay = client.watch_replay();
        let (sender, notices) = spawn_session(session_id, client, factory.attempt_timeout());
        let queue = queue.unwrap_or_else(|| EventQueue::spawn(events));

        let connection = status.borrow().clone();
        let projection = Projection::new();
        // Only the fallback replay keeps a startup note; Loading is transient
        // and must not leak into the session view.
        let startup_note = if replayed_from_one && note.as_deref() == Some(FALLBACK_NOTE) {
            note
        } else {
            None
        };

        let now = TokioInstant::now();
        let reconnect = next_episode(None, &connection, now);
        let (directory, branch) =
            crate::workspace_label::label(&std::env::current_dir().unwrap_or_default());
        let state = TuiState {
            agent: page.agent_id.to_string(),
            workspace: page.workspace_id.to_string(),
            directory,
            branch,
            session: SessionRef::from_page(&page),
            notes: Vec::new(),
            picker: SessionPickerState::default(),
            model_picker: ModelPickerState::default(),
            effort_picker: crate::view::EffortPickerState::default(),
            session_effort: crate::session_effort::SessionEffortState::default(),
            session_model: Default::default(),
            page,
            connection,
            draft: String::new(),
            draft_cursor: 0,
            draft_selection: None,
            shell_run: None,
            transcript_scroll: 0,
            detail: DetailLevel::default(),
            spinner_frame: 0,
            panel: PanelState::default(),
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
            mcp_loaded: None,
            replay_active: false,
            replay: None,
            catching_up: false,
            keybindings,
        };
        let prefetch_pending = page_has_more(&state.page);
        let mut running = Self {
            state,
            editor: Editor::default(),
            editor_drag: false,
            projection,
            queue,
            sender,
            status,
            replay,
            notices,
            factory,
            session_id,
            client_id,
            redraw: RedrawState::default(),
            pending_submit: None,
            // Only an untrusted workspace asks; a trusted or unknown one
            // never interrupts startup.
            pending_trust_prompt: workspace_trust
                .filter(|view| {
                    view.source == rsia_protocol::WorkspaceTrustSource::InteractiveDefault
                        && view.has_project_resources
                })
                .map(|view| view.trust),
            step_started_at: None,
            step_seq: None,
            reload_in_flight: false,
            reconnect,
            last_cancel: None,
            approval_press: ApprovalPress::default(),
            approval_in_flight: None,
            notifier: ApprovalNotifier::new(
                notifications,
                backend_from_env(),
                crate::terminal::TerminalWriter,
            ),
            history: PromptHistory::default(),
            epoch: now,
            last_window: None,
            window_epoch: 0,
            prefetch_pending,
            prefetch_in_flight: false,
            older_in_flight: false,
            cap: DEFAULT_CAP,
            page_available,
            clipboard,
            releases_reported,
            default_model_writer,
            activation: None,
            pending_attachments: Vec::new(),
            marker_seq: 0,
            pending_mention_prompt: None,
            mention_submit_in_flight: false,
            attachments_uploading: 0,
            paste_outbox,
            clipboard_reader,
            model_catalog: None,
            effort_candidates_rx: None,
        };
        // The first attach may already have dropped before `Ready` was built;
        // mirror that status here instead of waiting for a change that never
        // arrives.
        running.observe_status(running.state.connection.clone());
        if let Some(note) = startup_note {
            running.state.show_note(NoteKind::Paging, note);
        }
        // One query at attach (and again on every reconnect) seeds the skill-name cache;
        // the daemon pushes nothing for skills.
        running.sender.load_skills();
        // Attach starts the loaded MCP count. The actor re-queries while a
        // server is starting; nothing is pushed.
        running.sender.load_mcp_count();
        // One catalogue query at attach seeds the paste capability gate
        // (spec 70.2 §4 rule 3); the model picker re-queries on demand.
        running.sender.load_models(agent_id);
        running
    }

    /// Takes a status update, mirroring it into the projection, recording when
    /// the current reconnect began, and forgetting an unknown turn total.
    fn observe_status(&mut self, status: ResumeStatus) {
        let now = TokioInstant::now();
        self.reconnect = next_episode(self.reconnect, &status, now);
        if self.reconnect.is_none() {
            self.redraw.clear_slow_frame();
        }
        if matches!(status, ResumeStatus::Closed) {
            self.restore_queued_input();
        }
        self.state.connection = status;
        if !matches!(self.state.connection, ResumeStatus::Attached) {
            self.reset_step();
            if self.state.shell_run.take().is_some() {
                self.state
                    .show_note(NoteKind::Error, "shell run disconnected");
            }
        }
    }

    /// Puts close-orphaned queued drafts back into the editor.
    ///
    /// A `Closed` socket only proves the transport closed, not that the daemon
    /// process is gone, but no `turn.finished` can arrive to distribute the
    /// queue any more, so the client copy is all the user has (spec 145 §3.7).
    /// The text is appended to whatever the user typed while disconnected
    /// rather than replacing it. `Failed` is not terminal, so it keeps the
    /// marker: a reconnect replays the daemon-held queue back (spec 145 §8.5).
    fn restore_queued_input(&mut self) {
        if self.state.queued_inputs.is_empty() {
            return;
        }
        let restored = self
            .state
            .queued_inputs
            .iter()
            .map(|queued| queued.recall.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        self.state.queued_inputs.clear();
        self.state.show_note(
            NoteKind::Info,
            if restored.is_empty() {
                "connection closed; queued input restored"
            } else {
                "connection closed; queued input appended to the draft"
            },
        );
        if restored.is_empty() {
            return;
        }
        let existing = self.editor.text().trim_end().to_string();
        let combined = if existing.is_empty() {
            restored
        } else {
            format!("{existing}\n{restored}")
        };
        self.editor.set_text(combined);
        self.sync_draft();
    }

    /// Replaces every session-owned field with the newly opened session.
    ///
    /// The old actor is already running and is closed by the caller after this
    /// returns; this only swaps the state the loop reads. Prompt history, the
    /// detail level, the animation epoch, and the redraw gate describe the
    /// user's view of the process, not the session, so they survive a switch.
    fn rebind(&mut self, opened: OpenedSession) {
        let OpenedSession {
            session_id,
            client_id,
            page,
            client,
            events,
            page_available,
            replayed_from_one: _,
            keybindings,
            theme: _,
            notifications: _,
            workspace_trust: _,
        } = opened;
        // Both watches are subscribed before the client moves into the actor.
        let status = client.watch_status();
        let replay = client.watch_replay();
        let (sender, notices) = spawn_session(session_id, client, self.factory.attempt_timeout());
        let queue = EventQueue::spawn(events);

        let connection = status.borrow().clone();
        let projection = Projection::new();

        self.state.page = page;
        // The rows the old offset named belong to the old page (spec 237).
        self.state.transcript_scroll = 0;
        self.state.agent = self.state.page.agent_id.to_string();
        self.state.workspace = self.state.page.workspace_id.to_string();
        self.state.session = SessionRef::from_page(&self.state.page);
        self.state.connection = connection;
        self.state.notes.clear();
        self.state.picker = SessionPickerState::default();
        self.state.model_picker = ModelPickerState::default();
        self.state.effort_picker = crate::view::EffortPickerState::default();
        self.state.session_model = crate::session_model::SessionModelState::default();
        self.state.session_effort = crate::session_effort::SessionEffortState::default();
        self.state.panel.close();
        // A session switch never re-prompts for trust.
        self.pending_trust_prompt = None;
        self.state.expanded_tool = None;
        self.state.pending_load_older = false;
        self.state.approval = ApprovalPresentation::default();
        self.state.completion = crate::state::CompletionState::default();
        self.state.keybindings = keybindings;
        self.reset_step();
        // The old actor owned the pending `/effort` query; its reply is gone.
        self.effort_candidates_rx = None;

        self.projection = projection;
        self.queue = queue;
        self.state.replay = None;
        self.state.catching_up = false;
        self.sender = sender;
        self.notices = notices;
        self.status = status;
        self.replay = replay;
        self.session_id = session_id;
        self.client_id = client_id;

        self.pending_submit = None;
        // Queued input belongs to the session that accepted it; pasting it
        // into the next session's editor would submit it to the wrong agent.
        self.state.queued_inputs.clear();
        self.reload_in_flight = false;
        self.reconnect = next_episode(None, &self.state.connection, TokioInstant::now());
        // The old session's heartbeat phase belongs to its episode.
        self.redraw.clear_slow_frame();
        self.last_cancel = None;
        self.approval_press = ApprovalPress::default();
        self.approval_in_flight = None;
        self.last_window = None;
        self.window_epoch = 0;
        self.prefetch_pending = page_has_more(&self.state.page);
        self.prefetch_in_flight = false;
        self.older_in_flight = false;
        self.cap = DEFAULT_CAP;
        self.page_available = page_available;
        // A selection addresses rows of the old page; the new session has none
        // of them (spec 60.13 §3.8, AC-9).
        self.clear_selection_if_any();
    }

    /// Switches to `target` without leaving the old session on any failure.
    ///
    /// The new connection is fully attached before the view is rebound, so a
    /// failed open leaves the old session, page, draft, and connection intact.
    /// Only after the swap is the old actor closed, with a short budget; a
    /// close timeout is logged and never fails the switch.
    async fn switch_to(&mut self, target: SessionTarget) -> Result<(), String> {
        if self.state.page.facts.active_turn.is_some() {
            return Err("cancel the current turn first (Esc or Ctrl+C)".into());
        }
        if self.projection.replay_active() {
            return Err("wait for the replay to finish or press Esc".into());
        }
        let opened = crate::session::open_session(
            &self.factory,
            target.session_id,
            self.client_id,
            self.state.keybindings.clone(),
        )
        .await
        .map_err(|error| error.to_string())?;
        let old = self.sender.clone();
        let draft = self.editor.text().to_string();
        self.rebind(opened);
        if !draft.trim().is_empty() {
            self.history.push(draft);
        }
        self.editor.clear();
        self.sync_draft();
        const SWITCH_CLOSE_TIMEOUT: Duration = Duration::from_millis(250);
        if tokio::time::timeout(SWITCH_CLOSE_TIMEOUT, old.close())
            .await
            .is_err()
        {
            tracing::debug!("old session close timed out");
        }
        Ok(())
    }

    /// Read the replay watch and rebuild the page when the replay starts at 1.
    ///
    /// The client publishes the window before it releases the replayed
    /// envelopes, so calling this at the start of `apply_batch` guarantees the
    /// clear happens before any buffered replayed node is applied (spec 60.8
    /// §3.7 rule 5).
    fn sync_replay_window(&mut self) {
        let Some(window) = *self.replay.borrow() else {
            return;
        };
        if self.last_window == Some(window) {
            return;
        }
        self.last_window = Some(window);
        self.window_epoch = self.window_epoch.saturating_add(1);
        if window.from_seq <= 1 && window.replayed_through > 0 {
            // A rebuild from the first event drops every node the projection
            // held, so any selection anchors it (spec 60.13 §3.8).
            self.clear_selection_if_any();
            self.projection.begin_rebuild(&mut self.state);
            self.reset_step();
            // The note left over from a failed first-page read describes the
            // page the rebuild just dropped; replay progress replaces it in the
            // note segment (spec 61.8 §5).
            self.state.clear_note(NoteKind::Paging);
        }
        self.projection.set_replay_window(Some(window));
        if window.replayed_through == 0 {
            self.projection.finish_replay();
        }
        if self.projection.replay_active() && self.projection.reached(self.state.page.last_seq) {
            self.projection.finish_replay();
        }
    }

    /// Send the one owed prefetch and one older page per Alt+P.
    fn request_page_loads(&mut self) {
        if self.prefetch_pending && !self.prefetch_in_flight && self.state.page.has_more {
            self.prefetch_pending = false;
            self.prefetch_in_flight = true;
            self.sender
                .load_page(self.state.page.next_before_seq, PAGE_PREFETCH_LIMIT, false);
        }
        if self.state.pending_load_older && !self.older_in_flight {
            self.state.pending_load_older = false;
            if self.state.page.has_more {
                // The first older load raises the cap to 5000 once.
                self.cap = EXPANDED_CAP;
                self.older_in_flight = true;
                self.sender
                    .load_page(self.state.page.next_before_seq, PAGE_OLDER_LIMIT, true);
            } else {
                self.state.show_note(NoteKind::Paging, "no older messages");
            }
        }
    }

    /// Copies `text` and records the outcome as a transient status note.
    ///
    /// This is the final AC-16 backstop: the clipboard text passes through
    /// [`clipboard_text`] here, so no caller can put terminal control
    /// sequences or bidirectional overrides on the clipboard. Callers may pass
    /// text they already cleaned; the pass is idempotent.
    ///
    /// A confirmed or requested copy clears the selection and highlight: the
    /// drag had one purpose and is finished. A failed copy keeps the selection
    /// so the next attempt can retry the same text (spec 60.13 §3.8).
    fn copy_text(&mut self, text: &str, format: CopyFormat) -> CopyOutcome {
        let text = clipboard_text(text);
        let outcome = self.clipboard.copy(&text, format);
        self.state.show_note_for(
            NoteKind::Action,
            note_for(&outcome, &text),
            COPY_NOTE_LIFETIME,
        );
        if matches!(outcome, CopyOutcome::Confirmed | CopyOutcome::Requested(_)) {
            self.clear_selection_if_any();
        }
        outcome
    }

    /// Clears the selection, reporting whether any selection state was removed.
    ///
    /// The report covers the unpainted `pressed` state too, so a cleared press
    /// still repaints even when no highlight was on screen.
    ///
    /// A cleared keyboard selection has no focus left to move; leaving the
    /// mode open would make every movement key a no-op (spec 60.13 §3.6).
    fn clear_selection_if_any(&mut self) -> bool {
        let copy = &mut self.state.copy;
        let had = copy.anchor.is_some()
            || copy.focus.is_some()
            || copy.pressed.is_some()
            || copy.anchor_span.is_some()
            || copy.autoscroll.is_some();
        copy.clear();
        if copy.mode == CopyMode::Keyboard {
            copy.mode = CopyMode::Off;
        }
        had
    }
}

/// What one input event asks the loop to do.
enum InputEffect {
    /// Redraw a full frame now.
    Draw,
    /// Mark the view dirty and redraw at the next gate deadline. Used by
    /// high-frequency input such as the mouse wheel so a burst coalesces.
    Redraw,
    /// The event changed nothing the screen shows.
    Unchanged,
    /// A parsed slash command that the loop must execute asynchronously.
    Command(OwnedCommand),
    /// Close the session and return 0.
    Quit,
    /// The watchguard deadline forces process exit with 130.
    ForceExit,
    /// Abandon the replay and restart the session.
    Restart,
    /// Fetch the next page of sessions into the open picker.
    LoadMoreSessions(Cursor),
    /// Switch the view to another session.
    Switch(SessionTarget),
    /// Persist the selected model pair and publish it with `config.apply`.
    ModelSwitch {
        provider_id: String,
        model: String,
        env_override: bool,
    },
    /// Set the selected model pair as this session's override.
    SessionModelSwitch {
        provider_id: String,
        model: String,
        /// The selected model's configured effort, shown until the next turn.
        effort: Option<String>,
    },
    /// Set the highlighted level as this session's effort override.
    SessionEffortSwitch { effort: String },
}

/// The shared result of processing one input event.
enum InputOutcome {
    /// The event was handled and a frame drawn when needed.
    Continue,
    /// The event changed the view; the loop must mark it dirty and draw at
    /// the next gate deadline.
    Redraw,
    /// Exit the loop with this code.
    Exit(u8),
    /// The caller must restart the session and reset its watches.
    Restart,
    /// The caller must re-poll the watches owned by the newly bound session.
    Rebind,
}

/// Handles one input event for either the outer select arm or the catch-up
/// drain, including the draw it requests.
async fn handle_input_now<F: Frontend>(
    frontend: &mut F,
    running: &mut Running,
    event: InputEvent,
    watchdog: Option<&ExitWatchdog>,
) -> Result<InputOutcome, TuiError> {
    let note_before = running.state.note.clone();
    match handle_input(running, event, watchdog) {
        InputEffect::Draw => {
            draw_now(frontend, running, DrawMode::Full, TokioInstant::now())?;
            Ok(InputOutcome::Continue)
        }
        InputEffect::Redraw => Ok(InputOutcome::Redraw),
        InputEffect::Unchanged if running.state.note != note_before => {
            // An input that only wrote a status note still changes the screen.
            draw_now(frontend, running, DrawMode::Full, TokioInstant::now())?;
            Ok(InputOutcome::Continue)
        }
        InputEffect::Unchanged => Ok(InputOutcome::Continue),
        InputEffect::Command(command) => match run_owned_command(running, command).await {
            InputOutcome::Continue => {
                draw_now(frontend, running, DrawMode::Full, TokioInstant::now())?;
                Ok(InputOutcome::Continue)
            }
            InputOutcome::Exit(code) => {
                // `/quit` exits through the same close path as Ctrl-C: the
                // actor must acknowledge the close before the process leaves.
                shutdown(&running.sender).await;
                Ok(InputOutcome::Exit(code))
            }
            // A switch already drew nothing; the new session must be visible
            // on the next frame, so draw it now instead of waiting for an
            // event the new session may never produce.
            InputOutcome::Rebind => {
                draw_now(frontend, running, DrawMode::Full, TokioInstant::now())?;
                Ok(InputOutcome::Rebind)
            }
            outcome => Ok(outcome),
        },
        InputEffect::Quit => {
            shutdown(&running.sender).await;
            Ok(InputOutcome::Exit(0))
        }
        InputEffect::ForceExit => {
            shutdown(&running.sender).await;
            Ok(InputOutcome::Exit(130))
        }
        InputEffect::Restart => Ok(InputOutcome::Restart),
        InputEffect::LoadMoreSessions(cursor) => {
            let outcome = load_more_sessions(running, cursor).await;
            draw_now(frontend, running, DrawMode::Full, TokioInstant::now())?;
            Ok(outcome)
        }
        InputEffect::Switch(target) => {
            let created = target.created;
            let session_id = target.session_id;
            match running.switch_to(target).await {
                Ok(()) => {
                    draw_now(frontend, running, DrawMode::Full, TokioInstant::now())?;
                    Ok(InputOutcome::Rebind)
                }
                Err(reason) => {
                    // The picker is already closed; drawing here shows the
                    // closed list plus the failure note instead of a stale modal.
                    running.state.show_note(
                        NoteKind::Error,
                        switch_failure_note(created, session_id, &reason),
                    );
                    draw_now(frontend, running, DrawMode::Full, TokioInstant::now())?;
                    Ok(InputOutcome::Continue)
                }
            }
        }
        InputEffect::ModelSwitch {
            provider_id,
            model,
            env_override,
        } => {
            switch_default_model(running, &provider_id, &model, env_override).await;
            draw_now(frontend, running, DrawMode::Full, TokioInstant::now())?;
            Ok(InputOutcome::Continue)
        }
        InputEffect::SessionModelSwitch {
            provider_id,
            model,
            effort,
        } => {
            switch_session_model(running, &provider_id, &model, effort.as_deref()).await;
            draw_now(frontend, running, DrawMode::Full, TokioInstant::now())?;
            Ok(InputOutcome::Continue)
        }
        InputEffect::SessionEffortSwitch { effort } => {
            switch_session_effort(running, &effort).await;
            draw_now(frontend, running, DrawMode::Full, TokioInstant::now())?;
            Ok(InputOutcome::Continue)
        }
    }
}

/// Restarts the session after an Esc during replay.
///
/// Returns `Some(code)` when the failure is terminal for the loop; `None` means
/// the restart succeeded and a frame was drawn.
async fn restart_now<F: Frontend>(
    frontend: &mut F,
    running: &mut Running,
) -> Result<Option<u8>, TuiError> {
    match restart_session(running).await {
        Ok(()) => {
            draw_now(frontend, running, DrawMode::Full, TokioInstant::now())?;
            Ok(None)
        }
        Err(reason) => {
            mark_failed(running, reason);
            draw_now(frontend, running, DrawMode::Full, TokioInstant::now())?;
            shutdown(&running.sender).await;
            Ok(Some(1))
        }
    }
}

/// The next stored transcript offset for one wheel step.
///
/// `max` is the last full frame's scroll ceiling; `None` means no full frame
/// has been drawn, so the offset keeps its unbounded arithmetic.
fn scroll_offset(offset: usize, lines: i32, max: Option<usize>) -> usize {
    let next = if lines >= 0 {
        offset.saturating_add(usize::try_from(lines).unwrap_or(usize::MAX))
    } else {
        offset.saturating_sub(usize::try_from(lines.unsigned_abs()).unwrap_or(usize::MAX))
    };
    max.map_or(next, |max| next.min(max))
}

fn handle_input(
    running: &mut Running,
    event: InputEvent,
    watchdog: Option<&ExitWatchdog>,
) -> InputEffect {
    let pending_id = running
        .state
        .page
        .facts
        .pending_interaction
        .as_ref()
        .and_then(|interaction| ApprovalId::parse(&interaction.id).ok());
    if running
        .approval_in_flight
        .as_ref()
        .is_some_and(|inflight| pending_id.as_ref() != Some(inflight))
    {
        running.approval_in_flight = None;
    }
    let now = TokioInstant::now();
    running.sync_approval_presentation();
    match event {
        InputEvent::Resize(..) => {
            // A width change re-flows every row, so an old anchor no longer
            // names the text under it (spec 60.13 §3.8, AC-9).
            running.clear_selection_if_any();
            InputEffect::Draw
        }
        InputEvent::Scroll(lines) => {
            if running.state.page.facts.pending_interaction.is_some() {
                return InputEffect::Unchanged;
            }
            let offset = running.state.transcript_scroll;
            let next = scroll_offset(offset, lines, last_max_transcript_scroll());
            if next == offset {
                // Edge inertia at either end must not schedule a full repaint.
                return InputEffect::Unchanged;
            }
            running.state.transcript_scroll = next;
            InputEffect::Redraw
        }
        InputEvent::KeyRelease(key) => {
            if let Some(chord) = chord_for(key) {
                running.consume_activation(chord, KeyEventKind::Release, now);
            }
            InputEffect::Unchanged
        }
        InputEvent::Paste(text) => {
            if text.is_empty() && running.clipboard_reader.reads_file_urls() {
                // A macOS terminal sends an empty bracketed paste when the
                // clipboard holds an image or files (spec 70.1 §4 rule 2).
                return spawn_paste_read(running, false);
            }
            if running.state.page.facts.pending_interaction.is_some()
                || running.state.copy.mode == CopyMode::Keyboard
            {
                return InputEffect::Unchanged;
            }
            running.editor.insert_paste(&text);
            clear_editor_selection(running);
            running.history.stop();
            running.sync_draft();
            // Editor input clears the selection (spec 60.13 §3.8, AC-9).
            running.clear_selection_if_any();
            InputEffect::Draw
        }
        InputEvent::Mouse(mouse) => {
            with_last_frame_geometry(|frame| match frame {
                // A status-only frame dropped the snapshot; a hit-test can
                // never use stale rows (spec 60.13 §3.1 rule 6).
                None => InputEffect::Unchanged,
                Some(frame) => handle_mouse(running, mouse, frame),
            })
        }
        InputEvent::Key(key) => {
            let chord = chord_for(key);
            if let Some(chord) = chord
                && running.consume_activation(chord, key.kind, now)
            {
                return InputEffect::Unchanged;
            }
            // Ctrl-R retries the connection only when the driver has stopped
            // reconnecting on its own. While attached it is a no-op: a manual
            // reconnect would tear down a working session.
            if key.code == KeyCode::Char('r')
                && key.modifiers == KeyModifiers::CONTROL
                && running.state.copy.mode != CopyMode::Keyboard
            {
                if matches!(
                    running.state.connection,
                    ResumeStatus::Failed { .. } | ResumeStatus::Closed
                ) {
                    running.sender.reconnect();
                    return InputEffect::Draw;
                }
                return InputEffect::Unchanged;
            }
            if key.modifiers.contains(KeyModifiers::SUPER) {
                if running.state.modal_open() || running.state.copy.mode == CopyMode::Keyboard {
                    return InputEffect::Unchanged;
                }
                if matches!(key.code, KeyCode::Char('c' | 'C')) {
                    return copy_composer(running);
                }
                return handle_editor_input(running, key);
            }
            if completion::is_open_for_input(&running.state)
                && let Some(effect) = handle_completion_key(running, key, chord, now)
            {
                return effect;
            }
            let key_context = context(&running.state, running.projection.replay_active());
            let Some(action) = chord
                .and_then(|chord| resolve_in(&running.state.keybindings, &chord, &key_context))
            else {
                if key.modifiers.is_empty() {
                    match key.code {
                        KeyCode::Up => return handle_vertical_key(running, true),
                        KeyCode::Down => return handle_vertical_key(running, false),
                        _ => {}
                    }
                }
                return handle_editor_input(running, key);
            };
            if key.kind == KeyEventKind::Repeat && ends_a_layer(action, &key_context) {
                return InputEffect::Unchanged;
            }
            let activation = chord.map(|chord| Activation {
                chord,
                kind: key.kind,
            });
            let effect = match action {
                // A submit is editor input, so it clears the selection. The
                // clear repaints even when the submit itself changes nothing
                // (spec 60.13 §3.8, AC-9).
                Action::Submit => {
                    let cleared = running.clear_selection_if_any();
                    let effect = submit_draft(running);
                    draw_after_clear(cleared, effect)
                }
                // Completion rewrites the draft, so it is editor input too.
                Action::Complete => {
                    let cleared = running.clear_selection_if_any();
                    let effect = complete_draft(running);
                    draw_after_clear(cleared, effect)
                }
                Action::Newline => {
                    running.editor.newline();
                    clear_editor_selection(running);
                    running.history.stop();
                    running.sync_draft();
                    running.clear_selection_if_any();
                    InputEffect::Draw
                }
                // Copy mode owns every key it displays; the paste action
                // never fires there (spec 70.1 §4 rule 1).
                Action::PasteClipboard if running.state.copy.mode == CopyMode::Keyboard => {
                    InputEffect::Unchanged
                }
                Action::PasteClipboard => spawn_paste_read(running, true),
                Action::Interrupt => handle_ctrl_c(running, watchdog),
                // Esc clears after the ladder ran: a ladder step that only
                // closes an overlay still has to drop the highlight, and one
                // that redraws already does.
                Action::Escape(step) => {
                    let effect = handle_escape(running, step);
                    let cleared = running.clear_selection_if_any();
                    draw_after_clear(cleared, effect)
                }
                Action::Approval(approval_key) => {
                    handle_approval(running, approval_key, activation)
                }
                Action::PickerCancel => {
                    if running.state.effort_picker.open {
                        running.state.effort_picker.close();
                        InputEffect::Draw
                    } else if running.state.model_picker.open {
                        running.state.model_picker.close();
                        InputEffect::Draw
                    } else {
                        match apply_view_action(&mut running.state, Action::PickerCancel) {
                            ViewEffect::Redraw => InputEffect::Draw,
                            ViewEffect::Unchanged | ViewEffect::LoopOwned => InputEffect::Unchanged,
                        }
                    }
                }
                Action::PickerNext => {
                    if running.state.effort_picker.open {
                        running.state.effort_picker.next();
                        InputEffect::Draw
                    } else if running.state.model_picker.open {
                        running.state.model_picker.next();
                        InputEffect::Draw
                    } else if running.state.picker.open {
                        picker_next(running)
                    } else if running.state.panel.is_trust() {
                        running.state.panel.trust_next();
                        InputEffect::Draw
                    } else if running.state.panel.is_write_auth() {
                        running.state.panel.write_auth_next();
                        InputEffect::Draw
                    } else {
                        panel_scroll(running, true)
                    }
                }
                Action::PickerPrev => {
                    if running.state.effort_picker.open {
                        running.state.effort_picker.previous();
                        InputEffect::Draw
                    } else if running.state.model_picker.open {
                        running.state.model_picker.previous();
                        InputEffect::Draw
                    } else if running.state.picker.open {
                        running.state.picker.previous();
                        running.state.picker.sync_window(picker_visible_rows());
                        InputEffect::Draw
                    } else if running.state.panel.is_trust() {
                        running.state.panel.trust_previous();
                        InputEffect::Draw
                    } else if running.state.panel.is_write_auth() {
                        running.state.panel.write_auth_previous();
                        InputEffect::Draw
                    } else {
                        panel_scroll(running, false)
                    }
                }
                Action::PickerAccept => {
                    if running.state.panel.is_write_auth() {
                        accept_write_auth_prompt(running)
                    } else if running.state.panel.is_trust() {
                        accept_trust_prompt(running)
                    } else if running.state.effort_picker.open {
                        accept_effort_picker(running)
                    } else if running.state.model_picker.open {
                        accept_model_picker(running)
                    } else if running.state.picker.open {
                        accept_picker(running)
                    } else {
                        // An info panel never accepts; this arm only guards a
                        // stale action, so it swallows without a frame.
                        InputEffect::Unchanged
                    }
                }
                Action::PickerSetDefault => {
                    if running.state.model_picker.open {
                        set_default_from_picker(running)
                    } else {
                        InputEffect::Unchanged
                    }
                }
                Action::CopyToggle => toggle_copy_mode(running),
                Action::Copy(key) => handle_copy_key(running, key),
                other => match apply_view_action(&mut running.state, other) {
                    ViewEffect::Redraw => InputEffect::Draw,
                    ViewEffect::Unchanged | ViewEffect::LoopOwned => InputEffect::Unchanged,
                },
            };
            if let Some(chord) = chord
                && leaves_a_layer(action, &key_context)
            {
                running.arm_activation(chord, now);
            }
            running.sync_approval_presentation();
            effect
        }
    }
}

/// Handles one key that the keymap left to the editor.
fn handle_editor_input(running: &mut Running, key: crossterm::event::KeyEvent) -> InputEffect {
    let before = running.editor.text().to_string();
    let outcome = match crate::view::last_editor_rect() {
        Some(rect) => {
            handle_editor_key_with_layout(&mut running.editor, key, usize::from(rect.width))
        }
        None => handle_editor_key(&mut running.editor, key),
    };
    if matches!(
        outcome,
        EditorOutcome::Submit(_) | EditorOutcome::Newline | EditorOutcome::Changed
    ) {
        clear_editor_selection(running);
    }
    if running.editor.text() != before {
        running.history.stop();
    }
    match outcome {
        // Any key the editor consumes is input: it clears the selection even
        // when the edit itself is a no-op (spec 60.13 §3.8, AC-9).
        EditorOutcome::Submit(text) => {
            let cleared = running.clear_selection_if_any();
            let effect = submit_text(running, text);
            draw_after_clear(cleared, effect)
        }
        EditorOutcome::Newline | EditorOutcome::Changed => {
            running.clear_selection_if_any();
            running.sync_draft();
            InputEffect::Draw
        }
        EditorOutcome::CtrlC => InputEffect::Unchanged,
        EditorOutcome::Esc | EditorOutcome::Ignored => InputEffect::Unchanged,
    }
}

/// Keeps an effect that already repaints, or repaints because a clear did.
fn draw_after_clear(cleared: bool, effect: InputEffect) -> InputEffect {
    if cleared && matches!(effect, InputEffect::Unchanged) {
        InputEffect::Draw
    } else {
        effect
    }
}

/// Handles one mouse event against the rows of the last full frame.
///
/// Only the transcript area takes part: a `Down` elsewhere, or while a modal
/// owns input, clears the selection. A `Down` on the visible completion overlay
/// dismisses it and never starts a selection. `Moved`, other buttons, and the
/// wheel never change a selection (spec 60.13 §3.5, spec 61.5 AC-15).
fn handle_mouse(running: &mut Running, mouse: MouseEvent, frame: &FrameGeometry) -> InputEffect {
    let blocked = running.state.modal_open();
    match mouse.kind {
        MouseEventKind::Down(MouseButton::Left) => {
            if blocked {
                return clear_selection(running);
            }
            if let Some(effect) = click_completion(running, mouse) {
                return effect;
            }
            if let Some(effect) = click_editor(running, mouse) {
                return effect;
            }
            let Some(point) = point_at(frame, mouse.column, mouse.row) else {
                // A click outside the transcript is not a selection start.
                return clear_selection(running);
            };
            let now = std::time::Instant::now();
            let clicks = running.state.copy.click.register(&point, now);
            running.state.copy.press(point.clone(), clicks);
            let span = match clicks {
                2 => word_span(&frame.rows, &point),
                3 => line_span(&frame.rows, &point),
                _ => None,
            };
            if let Some(span) = span {
                running.state.copy.set_span(Some(span));
            }
            InputEffect::Draw
        }
        MouseEventKind::Drag(MouseButton::Left) => {
            if running.editor_drag {
                return drag_editor(running, mouse);
            }
            if blocked {
                return InputEffect::Unchanged;
            }
            let Some(point) = clamp_point(frame, mouse.column, mouse.row) else {
                return InputEffect::Unchanged;
            };
            // A same-cell drag is terminal jitter, not a selection: `drag`
            // reports it and the loop draws nothing. An edge autoscroll moves
            // the viewport, so it repaints even when the pointer cell repeats.
            let moved = running.state.copy.drag(point);
            let scrolled = update_autoscroll(running, frame, mouse.row);
            if moved || scrolled {
                InputEffect::Draw
            } else {
                InputEffect::Unchanged
            }
        }
        MouseEventKind::Up(MouseButton::Left) => {
            if running.editor_drag {
                return finish_editor_drag(running);
            }
            if blocked {
                return clear_selection(running);
            }
            // A release can itself collapse the selection when it lands back
            // on the press cell; that repaint must not be skipped.
            let mut collapsed = false;
            if running.state.copy.pressed.is_some()
                && let Some(point) = clamp_point(frame, mouse.column, mouse.row)
            {
                // Terminals that report no `Drag` still select from the press
                // to the release cell.
                collapsed = running.state.copy.drag(point);
            }
            let had_selection = running.state.copy.has_selection();
            if !running.state.copy.release() {
                return if had_selection || collapsed {
                    InputEffect::Draw
                } else {
                    InputEffect::Unchanged
                };
            }
            copy_range(running, frame)
        }
        _ => InputEffect::Unchanged,
    }
}

/// Copies the composer selection, or the whole draft when nothing is selected.
fn copy_composer(running: &mut Running) -> InputEffect {
    let text = running.editor.selection_text().or_else(|| {
        let draft = running.editor.text();
        (!draft.is_empty()).then(|| draft.to_string())
    });
    let Some(text) = text else {
        return InputEffect::Unchanged;
    };
    running.copy_text(&text, CopyFormat::PlainText);
    InputEffect::Draw
}

/// Drops the composer selection and any active composer drag.
fn clear_editor_selection(running: &mut Running) {
    running.editor.clear_selection();
    running.editor_drag = false;
}

/// Places the caret at the cell a left press landed on inside the editor.
///
/// Returns `None` when the press is outside the editor or on a rule row, so
/// the transcript selection path can keep its existing behavior.
fn click_editor(running: &mut Running, mouse: MouseEvent) -> Option<InputEffect> {
    let rect = crate::view::last_editor_rect()?;
    if !rect.contains((mouse.column, mouse.row).into()) {
        return None;
    }
    let display = shell::display(
        &running.state.draft,
        running.state.draft_cursor,
        running.state.draft_selection,
    );
    let offset = crate::view::editor_offset_at(
        display.draft,
        display.cursor,
        usize::from(rect.width),
        usize::from(rect.height),
        usize::from(mouse.column - rect.x),
        usize::from(mouse.row - rect.y),
    )?;
    let offset = display.raw_offset(offset);
    running.editor.set_cursor_chars(offset);
    running.editor.set_selection_anchor(offset);
    running.editor_drag = true;
    running.sync_draft();
    let _ = running.clear_selection_if_any();
    Some(InputEffect::Draw)
}

/// Extends the composer selection to the dragged cell.
fn drag_editor(running: &mut Running, mouse: MouseEvent) -> InputEffect {
    let Some(rect) = crate::view::last_editor_rect() else {
        return InputEffect::Unchanged;
    };
    let Some(offset) = clamp_editor_offset(running, rect, mouse) else {
        return InputEffect::Unchanged;
    };
    running.editor.set_cursor_chars(offset);
    running.sync_draft();
    let _ = running.clear_selection_if_any();
    InputEffect::Draw
}

/// Ends a composer drag, dropping the anchor when the pointer never moved.
fn finish_editor_drag(running: &mut Running) -> InputEffect {
    let text = running.editor.selection_text();
    running.editor.clear_selection();
    running.editor_drag = false;
    running.sync_draft();
    if let Some(text) = text {
        running.copy_text(&text, CopyFormat::PlainText);
    }
    InputEffect::Draw
}

/// Maps a cell to a composer offset, clamping to the visible content rows.
fn clamp_editor_offset(
    running: &Running,
    rect: ratatui::layout::Rect,
    mouse: MouseEvent,
) -> Option<usize> {
    if rect.width == 0 || rect.height < 3 {
        return None;
    }
    let first = rect.y.saturating_add(1);
    let last = rect.y.saturating_add(rect.height).saturating_sub(2);
    let row = mouse.row.clamp(first, last);
    let column = mouse
        .column
        .clamp(rect.x, rect.x.saturating_add(rect.width - 1));
    let display = shell::display(
        &running.state.draft,
        running.state.draft_cursor,
        running.state.draft_selection,
    );
    crate::view::editor_offset_at(
        display.draft,
        display.cursor,
        usize::from(rect.width),
        usize::from(rect.height),
        usize::from(column - rect.x),
        usize::from(row - rect.y),
    )
    .map(|offset| display.raw_offset(offset))
}

/// Dismisses the overlay when a left press lands on its rect.
///
/// `None` means the press is not on the overlay, so the transcript selection
/// path can take it (spec 61.5 AC-15).
fn click_completion(running: &mut Running, mouse: MouseEvent) -> Option<InputEffect> {
    let rect = completion::last_completion_rect()?;
    if !rect.contains((mouse.column, mouse.row).into()) {
        return None;
    }
    completion::dismiss(&mut running.state);
    let _ = running.clear_selection_if_any();
    Some(InputEffect::Draw)
}

/// Clears the selection, repainting when any selection state was removed.
fn clear_selection(running: &mut Running) -> InputEffect {
    if running.clear_selection_if_any() {
        InputEffect::Draw
    } else {
        InputEffect::Unchanged
    }
}

/// Arms, ticks, or disarms the edge autoscroll for one drag event.
///
/// A drag that reaches the top or bottom row of `frame.area` arms autoscroll
/// in that direction and nudges the viewport one row immediately. A drag that
/// leaves the edge, reverses, or has nowhere to scroll disarms it; once armed,
/// the loop's 50ms deadline owns every further nudge.
///
/// Returns whether the viewport or the focus moved.
fn update_autoscroll(running: &mut Running, frame: &FrameGeometry, row: u16) -> bool {
    let area = frame.area;
    if frame.rows.is_empty() || area.height == 0 {
        return false;
    }
    let bottom = area.y.saturating_add(area.height - 1);
    let direction = if row <= area.y {
        Some(ScrollDirection::Up)
    } else if row >= bottom {
        Some(ScrollDirection::Down)
    } else {
        None
    };

    let copy = &mut running.state.copy;
    let Some(direction) = direction else {
        // Left the edge: nothing should keep nudging.
        copy.set_autoscroll(None, TokioInstant::now());
        return false;
    };
    if copy.autoscroll.map(|armed| armed.direction) == Some(direction) {
        // Still pushing the same edge; the deadline tick nudges next.
        return false;
    }

    // Only a drag whose focus lies past the anchor in this direction is
    // consistent: the selection grows instead of collapsing through the
    // anchor (spec 60.13 §3.5 rule 1).
    let consistent = copy.focus.as_ref().zip(copy.anchor.as_ref()).is_some_and(
        |(focus, anchor)| match direction {
            ScrollDirection::Up => focus.row < anchor.row,
            ScrollDirection::Down => focus.row > anchor.row,
        },
    );
    let scroll = running.state.transcript_scroll;
    let ceiling = max_scroll(frame.rows.len(), area.height);
    let can_scroll = match direction {
        ScrollDirection::Up => scroll < ceiling,
        ScrollDirection::Down => scroll > 0,
    };
    if !(can_scroll && consistent) {
        copy.set_autoscroll(None, TokioInstant::now());
        return false;
    }

    copy.set_autoscroll(Some(direction), TokioInstant::now());
    copy.tick_autoscroll(&frame.rows, area, &mut running.state.transcript_scroll)
}

/// Clamps a mouse cell into the transcript area and maps it to a point.
fn clamp_point(frame: &FrameGeometry, column: u16, row: u16) -> Option<SelectionPoint> {
    let area = frame.area;
    if area.width == 0 || area.height == 0 {
        return None;
    }
    let column = column.clamp(area.x, area.x.saturating_add(area.width - 1));
    let row = row.clamp(area.y, area.y.saturating_add(area.height - 1));
    point_at(frame, column, row)
}

/// The text [`Running::copy_text`] hands to the clipboard and the copy note.
///
/// Every copy path funnels through here, so a caller that forgets to sanitize
/// cannot reopen clipboard injection. Already-clean text is unchanged, which
/// keeps the double pass on the existing callers free of surprises
/// (spec 60.13 AC-16).
fn clipboard_text(text: &str) -> String {
    crate::view::clean_text(text)
}

/// Extracts the current selection from the last frame and copies it.
///
/// The range comes from [`CopyState::range`], the same call the highlight uses,
/// so the copied text is exactly the highlighted text (spec 60.13 §3.3.1,
/// AC-7). An empty or whitespace-only range never reaches a backend; it reports
/// `Selection is empty` and leaves the clipboard untouched (spec 60.13 §3.4).
fn copy_range(running: &mut Running, frame: &FrameGeometry) -> InputEffect {
    // A vanished node and an empty range both extract to `None`, but only the
    // latter keeps the selection: a selection whose anchors no longer exist
    // is cleared instead (spec 60.13 §3.2 rule 6). Reload, rebuild, restart,
    // and switch clear before this point; `merge_older` eviction at the
    // retention cap is the remaining non-reload path that can still remove a
    // node out from under a live selection. No integration fixture reaches
    // eviction today, so only the unit-level `normalized` test covers this
    // branch.
    // `range` is the one range the highlight and every copy path read, so the
    // widened mouse end reaches the clipboard too (spec 60.13 §3.3.1, AC-7).
    let Some((start, end)) = running.state.copy.range(&frame.rows) else {
        return clear_selection(running);
    };
    match extract_text(&frame.rows, &start, &end) {
        Some(text) => {
            running.copy_text(&text, CopyFormat::PlainText);
        }
        None => {
            running
                .state
                .show_note_for(NoteKind::Action, SELECTION_EMPTY_NOTE, COPY_NOTE_LIFETIME);
        }
    }
    InputEffect::Draw
}

/// Enters or leaves keyboard copy mode (spec 60.13 §3.6).
///
/// `Alt+Y` toggles keyboard copy mode, including from a mouse selection.
/// Entering places both ends at the start of the last visible row, so the
/// first `Shift+Down` grows a selection from content the user can see. Without
/// a recorded frame there is no row to address: entering is a no-op, and a
/// leftover mouse highlight is cleared rather than left under a keyboard mode
/// that cannot reach it.
fn toggle_copy_mode(running: &mut Running) -> InputEffect {
    if running.state.copy.mode == CopyMode::Keyboard {
        return leave_copy_mode(running);
    }
    with_last_frame_geometry(|frame| match frame {
        Some(frame) if !frame.rows.is_empty() && frame.area.height > 0 => {
            let last = frame
                .first_visible_row
                .saturating_add(usize::from(frame.area.height) - 1)
                .min(frame.rows.len() - 1);
            // The transcript may end in a visual spacer; anchor on the last
            // row that actually carries text so the first selection is visible.
            let last = (frame.first_visible_row..=last)
                .rev()
                .find(|row| {
                    !crate::view::clean_text(&frame.rows[*row].text)
                        .trim()
                        .is_empty()
                })
                .unwrap_or(last);
            let point = point_for_row(&frame.rows, last, 0);
            let copy = &mut running.state.copy;
            copy.clear();
            copy.mode = CopyMode::Keyboard;
            copy.anchor = Some(point.clone());
            copy.focus = Some(point);
            InputEffect::Draw
        }
        _ => {
            if running.state.copy.mode == CopyMode::Off {
                return InputEffect::Unchanged;
            }
            running.state.copy.clear();
            running.state.copy.mode = CopyMode::Off;
            InputEffect::Draw
        }
    })
}

/// Leaves copy mode and drops the selection.
fn leave_copy_mode(running: &mut Running) -> InputEffect {
    let copy = &mut running.state.copy;
    let had = copy.mode != CopyMode::Off || copy.anchor.is_some() || copy.focus.is_some();
    copy.clear();
    copy.mode = CopyMode::Off;
    if had {
        InputEffect::Draw
    } else {
        InputEffect::Unchanged
    }
}

/// Handles one key the exclusive CopyMode layer assigned.
fn handle_copy_key(running: &mut Running, key: CopyKey) -> InputEffect {
    match key {
        CopyKey::Swallow => InputEffect::Unchanged,
        CopyKey::Exit => leave_copy_mode(running),
        CopyKey::Copy => with_last_frame_geometry(|frame| match frame {
            Some(frame) => copy_keyboard_selection(running, frame),
            None => leave_copy_mode(running),
        }),
        CopyKey::SelectAll => with_last_frame_geometry(|frame| match frame {
            Some(frame) => select_visible_rows(running, frame),
            None => InputEffect::Unchanged,
        }),
        key => with_last_frame_geometry(|frame| match frame {
            Some(frame) => move_copy_focus(running, frame, key),
            None => InputEffect::Unchanged,
        }),
    }
}

/// Copies the keyboard selection and leaves the mode when the copy succeeded.
///
/// A failed backend or an empty range keeps both the mode and the selection so
/// the user can retry; a successful copy clears both (spec 60.13 §3.7).
fn copy_keyboard_selection(running: &mut Running, frame: &FrameGeometry) -> InputEffect {
    if running.state.copy.normalized(&frame.rows).is_none() {
        // The node vanished while the mode was open: there is nothing left to
        // copy, so leave instead of keeping unreachable anchors.
        return leave_copy_mode(running);
    }
    copy_range(running, frame)
}

/// Selects every row of the current viewport.
fn select_visible_rows(running: &mut Running, frame: &FrameGeometry) -> InputEffect {
    if frame.rows.is_empty() || frame.area.height == 0 {
        return InputEffect::Unchanged;
    }
    let last = frame.rows.len() - 1;
    let first = frame.first_visible_row.min(last);
    let bottom = first
        .saturating_add(usize::from(frame.area.height) - 1)
        .min(last);
    let anchor = point_for_row(&frame.rows, first, 0);
    let focus = point_for_row(&frame.rows, bottom, usize::MAX);
    let copy = &mut running.state.copy;
    copy.anchor = Some(anchor);
    copy.focus = Some(focus);
    copy.anchor_span = None;
    copy.autoscroll = None;
    InputEffect::Draw
}

/// Moves the copy-mode focus and extends or resets the selection.
///
/// A vertical move clamped at a document edge extends to that row's end (or
/// start when moving up), so `Shift+Down` on the last row selects the line
/// rather than doing nothing. Unshifted movement re-anchors at the new point,
/// which collapses any selection.
fn move_copy_focus(running: &mut Running, frame: &FrameGeometry, key: CopyKey) -> InputEffect {
    if frame.rows.is_empty() || frame.area.height == 0 {
        return InputEffect::Unchanged;
    }
    let Some(focus) = running.state.copy.focus.clone() else {
        return InputEffect::Unchanged;
    };
    let last = frame.rows.len() - 1;
    let page = usize::from(frame.area.height);
    let extend = matches!(
        key,
        CopyKey::SelectUp
            | CopyKey::SelectDown
            | CopyKey::SelectPageUp
            | CopyKey::SelectPageDown
            | CopyKey::SelectHome
            | CopyKey::SelectEnd
    );
    let vertical = matches!(
        key,
        CopyKey::Up
            | CopyKey::Down
            | CopyKey::PageUp
            | CopyKey::PageDown
            | CopyKey::SelectUp
            | CopyKey::SelectDown
            | CopyKey::SelectPageUp
            | CopyKey::SelectPageDown
    );
    let (row, mut column) = match key {
        CopyKey::Up | CopyKey::SelectUp => (focus.row.saturating_sub(1), focus.column),
        CopyKey::Down | CopyKey::SelectDown => {
            (focus.row.saturating_add(1).min(last), focus.column)
        }
        CopyKey::PageUp | CopyKey::SelectPageUp => (focus.row.saturating_sub(page), focus.column),
        CopyKey::PageDown | CopyKey::SelectPageDown => {
            (focus.row.saturating_add(page).min(last), focus.column)
        }
        CopyKey::Home | CopyKey::SelectHome => (focus.row, 0),
        CopyKey::End | CopyKey::SelectEnd => (focus.row, usize::MAX),
        CopyKey::Top => (0, 0),
        CopyKey::Bottom => (last, usize::MAX),
        CopyKey::Copy | CopyKey::Exit | CopyKey::SelectAll | CopyKey::Swallow => {
            return InputEffect::Unchanged;
        }
    };
    let row = row.min(last);
    if extend && vertical && row == focus.row {
        column = if matches!(key, CopyKey::SelectUp | CopyKey::SelectPageUp) {
            0
        } else {
            usize::MAX
        };
    }
    let target = point_for_row(&frame.rows, row, column);

    let copy = &mut running.state.copy;
    let old_anchor = copy.anchor.clone();
    let old_focus = copy.focus.clone();
    if extend {
        if copy.anchor.is_none() {
            copy.anchor = old_focus.clone();
        }
    } else {
        copy.anchor = Some(target.clone());
    }
    copy.focus = Some(target);
    copy.anchor_span = None;
    copy.autoscroll = None;
    if copy.anchor == old_anchor && copy.focus == old_focus {
        InputEffect::Unchanged
    } else {
        InputEffect::Draw
    }
}

/// Handles one key while the completion overlay is open.
///
/// `None` means the key falls through to the keymap. That covers a key this
/// layer does not use, and an `Enter`/`Tab` whose highlighted name already is
/// the command token (spec 61.5 §3.5).
fn handle_completion_key(
    running: &mut Running,
    key: crossterm::event::KeyEvent,
    chord: Option<KeyChord>,
    now: TokioInstant,
) -> Option<InputEffect> {
    if !key.modifiers.is_empty() {
        return None;
    }
    let changed = match key.code {
        KeyCode::Up | KeyCode::Down => {
            let len = completion::items(&running.state).len();
            let height = completion::visible_height(&running.state);
            let delta = if key.code == KeyCode::Up { -1 } else { 1 };
            completion::move_selection(&mut running.state.completion, len, height, delta)
        }
        KeyCode::PageUp | KeyCode::PageDown => {
            let len = completion::items(&running.state).len();
            let height = completion::visible_height(&running.state);
            let down = key.code == KeyCode::PageDown;
            completion::page(&mut running.state.completion, len, height, down)
        }
        KeyCode::Enter | KeyCode::Tab => {
            let suppressed = completion::accept(&running.state, &mut running.editor)?;
            clear_editor_selection(running);
            running.history.stop();
            // `sync_draft` is the one writer of the draft mirror; it also
            // resets the selection and window for the changed text.
            running.sync_draft();
            running.state.completion.suppressed = Some(suppressed);
            // Accepting rewrites the draft, so it is editor input and clears
            // the transcript selection (spec 60.13 §3.8).
            let _ = running.clear_selection_if_any();
            return Some(InputEffect::Draw);
        }
        KeyCode::Esc => {
            completion::dismiss(&mut running.state);
            if let Some(chord) = chord {
                running.arm_activation(chord, now);
            }
            return Some(InputEffect::Draw);
        }
        _ => return None,
    };
    Some(if changed {
        InputEffect::Draw
    } else {
        InputEffect::Unchanged
    })
}

/// Applies one Tab completion to the command token when the overlay is closed.
fn complete_draft(running: &mut Running) -> InputEffect {
    if crate::input::apply_editor_completion(&mut running.editor) {
        clear_editor_selection(running);
        running.history.stop();
        running.sync_draft();
        InputEffect::Draw
    } else {
        InputEffect::Unchanged
    }
}

/// Moves the picker selection down, asking for the next page at the last row.
///
/// On the last row with more items, `Down` requests the next page. A failed
/// request stays retryable: the next `Down` clears the failure flag and asks
/// for the same cursor again.
fn picker_next(running: &mut Running) -> InputEffect {
    let needs_page = running.state.picker.next();
    running.state.picker.sync_window(picker_visible_rows());
    let picker = &running.state.picker;
    if needs_page
        && picker.has_more
        && !picker.loading_more
        && let Some(cursor) = picker.next_cursor.clone()
    {
        running.state.picker.loading_more = true;
        running.state.picker.load_more_failed = false;
        return InputEffect::LoadMoreSessions(cursor);
    }
    InputEffect::Draw
}

/// The content rows the last frame showed, or every row before the first frame.
fn picker_visible_rows() -> usize {
    crate::view::panel::last_visible_rows().unwrap_or(usize::MAX)
}

/// Scrolls the open info panel one row, repainting only when it moved.
///
/// The visible row count comes from the last frame; before the first frame it
/// is the whole list, which leaves no room to scroll.
fn panel_scroll(running: &mut Running, down: bool) -> InputEffect {
    let total = crate::view::panel::row_count(&running.state);
    let visible = crate::view::panel::last_visible_rows().unwrap_or(total);
    let before = running.state.panel.scroll;
    running
        .state
        .panel
        .scroll_by(if down { 1 } else { -1 }, total, visible);
    if running.state.panel.scroll == before {
        InputEffect::Unchanged
    } else {
        InputEffect::Draw
    }
}

/// Accepts the highlighted session.
///
/// The current session only closes the picker; any other summary is a switch
/// target. The target's workspace comes from the page the switch fetches, not
/// from the summary.
fn accept_picker(running: &mut Running) -> InputEffect {
    let Some(summary) = running.state.picker.accept() else {
        running.state.picker.close();
        return InputEffect::Draw;
    };
    if summary.session_id == running.state.session.session_id {
        running.state.picker.close();
        return InputEffect::Draw;
    }
    running.state.picker.close();
    InputEffect::Switch(SessionTarget {
        session_id: summary.session_id,
        created: false,
    })
}

/// Accepts the highlighted model choice as this session's override.
///
/// The picker closes synchronously before the request effect leaves this
/// function, so a second Enter can never produce a second `session.model`.
/// A pinned catalogue only writes a note.
fn accept_model_picker(running: &mut Running) -> InputEffect {
    let pinned = running.state.model_picker.catalog.source == ModelSourceView::AgentPinned;
    let Some(choice) = running.state.model_picker.accept() else {
        running.state.model_picker.close();
        if pinned {
            running
                .state
                .show_note(NoteKind::Error, "model is pinned by the agent binding");
        }
        return InputEffect::Draw;
    };
    let source = running.state.model_picker.catalog.source;
    running.state.model_picker.close();
    if source == ModelSourceView::AgentPinned {
        running
            .state
            .show_note(NoteKind::Error, "model is pinned by the agent binding");
        return InputEffect::Draw;
    }
    InputEffect::SessionModelSwitch {
        provider_id: choice.provider_id,
        model: choice.model,
        effort: choice.effort,
    }
}

/// Accepts the highlighted level as this session's effort override.
///
/// The picker closes synchronously before the request effect leaves this
/// function, so a second Enter can never produce a second `session.effort`.
/// An empty picker only closes.
fn accept_effort_picker(running: &mut Running) -> InputEffect {
    let Some(effort) = running.state.effort_picker.accept() else {
        running.state.effort_picker.close();
        return InputEffect::Draw;
    };
    running.state.effort_picker.close();
    InputEffect::SessionEffortSwitch { effort }
}

/// Accepts the highlighted trust choice.
///
/// The first choice keeps the current state, so it only closes the panel and
/// writes nothing. The second choice flips the state through the existing
/// `workspace.update` path; an ephemeral workspace has nothing to write.
fn accept_trust_prompt(running: &mut Running) -> InputEffect {
    let Some(current) = running.state.panel.trust else {
        return InputEffect::Unchanged;
    };
    let selected = running.state.panel.trust_selection;
    running.state.panel.close();
    if selected == 0 {
        return InputEffect::Draw;
    }
    let target = current.opposite();
    let workspace = running.state.session.workspace_id.clone();
    running.sender.update_trust(workspace, target);
    running
        .state
        .show_note(NoteKind::Info, "updating workspace trust…");
    InputEffect::Draw
}

/// Accepts the highlighted workspace write authorization choice.
///
/// The panel closes synchronously before the request leaves, so a second Enter
/// can never send a second write. The first choice grants for the active
/// session only, the second grants for seven days, and the third revokes the
/// workspace grant.
fn accept_write_auth_prompt(running: &mut Running) -> InputEffect {
    let Some(choice) = running.state.panel.write_auth_choice else {
        return InputEffect::Unchanged;
    };
    let workspace = running.state.session.workspace_id.clone();
    let session = running.state.session.session_id;
    running.state.panel.close();
    let (action, lifetime, session) = match choice {
        WriteAuthChoice::AllowSession => (
            WriteAuthorizationAction::Grant,
            Some(WriteAuthorizationLifetime::Session),
            Some(session),
        ),
        WriteAuthChoice::AllowWorkspace => (
            WriteAuthorizationAction::Grant,
            Some(WriteAuthorizationLifetime::Workspace),
            None,
        ),
        WriteAuthChoice::Revoke => (
            WriteAuthorizationAction::Revoke,
            Some(WriteAuthorizationLifetime::Workspace),
            None,
        ),
    };
    running
        .sender
        .set_write_authorization(workspace, action, lifetime, session);
    running
        .state
        .show_note(NoteKind::Info, "updating workspace write authorization…");
    InputEffect::Draw
}

/// Saves the highlighted model choice as the deployment default.
///
/// This is the 60.17 write path unchanged: the picker closes synchronously so
/// a second `s` cannot produce a second `config.apply`, and a pinned catalogue
/// or a missing writer only writes a note.
fn set_default_from_picker(running: &mut Running) -> InputEffect {
    let pinned = running.state.model_picker.catalog.source == ModelSourceView::AgentPinned;
    let Some(choice) = running.state.model_picker.accept() else {
        running.state.model_picker.close();
        if pinned {
            running
                .state
                .show_note(NoteKind::Error, "model is pinned by the agent binding");
        }
        return InputEffect::Draw;
    };
    let source = running.state.model_picker.catalog.source;
    running.state.model_picker.close();
    if source == ModelSourceView::AgentPinned {
        running
            .state
            .show_note(NoteKind::Error, "model is pinned by the agent binding");
        return InputEffect::Draw;
    }
    if running.default_model_writer.is_none() {
        running
            .state
            .show_note(NoteKind::Error, "model switch unavailable");
        return InputEffect::Draw;
    }
    InputEffect::ModelSwitch {
        provider_id: choice.provider_id,
        model: choice.model,
        env_override: source == ModelSourceView::EnvOverride,
    }
}

/// Sets the session-scoped model override and updates the local display.
///
/// The response is the display's authority: the status bar and the picker
/// title change before the next turn. A failure changes nothing, so the
/// previous display survives (spec 60.19 §3.6, review focus 4).
async fn switch_session_model(
    running: &mut Running,
    provider_id: &str,
    model: &str,
    effort: Option<&str>,
) {
    let params = SessionModelParams {
        session_id: running.state.session.session_id,
        provider_id: Some(provider_id.to_string()),
        model: Some(model.to_string()),
        alias: None,
    };
    if let Some(view) = request_session_model(running, &params).await {
        apply_session_model(running, view, Some(effort.map(str::to_string)));
    }
}

/// `/model <alias>`: the daemon resolves the alias and owns every check.
///
/// No catalog request and no local pinned prediction: the one-argument path
/// sends only `session.model { alias }` (spec 150 §3.3). Returns `true` when
/// the daemon applied the switch, so the caller can clear the draft.
async fn switch_session_model_alias(running: &mut Running, alias: &str) -> bool {
    let params = SessionModelParams {
        session_id: running.state.session.session_id,
        provider_id: None,
        model: None,
        alias: Some(alias.to_string()),
    };
    match request_session_model(running, &params).await {
        Some(view) => {
            // Do not reveal an effort value for the alias target; the status
            // bar keeps its current fallback until the next facts refresh.
            apply_session_model(running, view, None);
            true
        }
        None => false,
    }
}

/// Sends one `session.model` request and decodes the view, reporting a note on
/// every failure. The picker path and the alias path share this transport.
async fn request_session_model(
    running: &mut Running,
    params: &SessionModelParams,
) -> Option<SessionModelView> {
    let params = match serde_json::to_value(params) {
        Ok(params) => params,
        Err(error) => {
            report_model_failure(
                running,
                format!("model switch failed: invalid request: {error}"),
            );
            return None;
        }
    };
    let Ok(key) = fresh_key() else {
        report_model_failure(
            running,
            "model switch failed: bad idempotency key".to_string(),
        );
        return None;
    };
    match running
        .sender
        .request("session.model", params, Some(key))
        .await
    {
        Ok(Ok(value)) => match serde_json::from_value::<SessionModelView>(value) {
            Ok(view) => Some(view),
            Err(error) => {
                report_model_failure(
                    running,
                    format!("model switch failed: invalid result: {error}"),
                );
                None
            }
        },
        Ok(Err(error)) => {
            report_model_failure(running, model_switch_failure_note(&error));
            None
        }
        Err(_) => {
            report_model_failure(
                running,
                model_switch_failure_note(&rsia_client::ClientError::Closed),
            );
            None
        }
    }
}

/// Applies an accepted `session.model` response to the local display.
///
/// `reveal_effort` is `Some(_)` only on the picker path; the alias path passes
/// `None` so it never calls `set_display_effort`.
fn apply_session_model(
    running: &mut Running,
    view: SessionModelView,
    reveal_effort: Option<Option<String>>,
) {
    running
        .state
        .session_model
        .apply(view.source, view.provider_id, view.model.clone());
    if let Some(effort) = reveal_effort {
        running.state.session_model.set_display_effort(effort);
    }
    let note = if view.source == ModelSourceView::SessionOverride {
        format!("Model → {}", view.model)
    } else {
        "Model → deployment default".to_string()
    };
    running.state.show_note(NoteKind::Info, note);
}

/// Sets the session-scoped effort override and updates the local display.
///
/// The response is the display's authority. A failure changes nothing, so the
/// previous level survives (spec 60.20 §3.4, review focus 5). The request
/// never writes `config.toml`: only `session.effort` leaves this function.
///
/// Returns whether the daemon accepted and applied the switch; the `/effort
/// <level>` path clears the draft only on success (spec 60.20.1 §3.4).
async fn switch_session_effort(running: &mut Running, effort: &str) -> bool {
    let params = match serde_json::to_value(SessionEffortParams {
        session_id: running.state.session.session_id,
        effort: effort.to_string(),
    }) {
        Ok(params) => params,
        Err(error) => {
            report_effort_failure(
                running,
                format!("effort switch failed: invalid request: {error}"),
            );
            return false;
        }
    };
    let Ok(key) = fresh_key() else {
        report_effort_failure(
            running,
            "effort switch failed: bad idempotency key".to_string(),
        );
        return false;
    };
    match running
        .sender
        .request("session.effort", params, Some(key))
        .await
    {
        Ok(Ok(value)) => match serde_json::from_value::<SessionEffortView>(value) {
            Ok(view) => {
                running
                    .state
                    .session_effort
                    .apply(view.source, view.effort.as_deref());
                let note = match view.source {
                    EffortSourceView::SessionOverride => {
                        format!("Effort → {}", view.effort.as_deref().unwrap_or("unknown"))
                    }
                    EffortSourceView::ModelDefault => "Effort → model default".to_string(),
                };
                running.state.show_note(NoteKind::Info, note);
                true
            }
            Err(error) => {
                report_effort_failure(
                    running,
                    format!("effort switch failed: invalid result: {error}"),
                );
                false
            }
        },
        Ok(Err(error)) => {
            report_effort_failure(running, effort_switch_failure_note(&error));
            false
        }
        Err(_) => {
            report_effort_failure(
                running,
                effort_switch_failure_note(&rsia_client::ClientError::Closed),
            );
            false
        }
    }
}

/// The note one failed `session.effort` leaves.
fn effort_switch_failure_note(error: &rsia_client::ClientError) -> String {
    format!("effort switch failed: {error}")
}

/// Shows "effort switch failed" without touching the current display.
fn report_effort_failure(running: &mut Running, note: String) {
    running.state.show_note(NoteKind::Error, note);
}

/// Prepares the deployment text, publishes it once, and notes the outcome.
///
/// The writer runs before any request: a failed preparation sends nothing.
async fn switch_default_model(
    running: &mut Running,
    provider_id: &str,
    model: &str,
    env_override: bool,
) {
    let Some(writer) = running.default_model_writer.clone() else {
        running
            .state
            .show_note(NoteKind::Error, "model switch unavailable");
        return;
    };
    let content = match writer.prepare(provider_id, model) {
        Ok(content) => content,
        Err(reason) => {
            report_model_failure(running, format!("model switch failed: {reason}"));
            return;
        }
    };
    let params = match serde_json::to_value(ConfigApplyParams {
        generation: None,
        dry_run: None,
        content: Some(content),
        expected_version: None,
    }) {
        Ok(params) => params,
        Err(error) => {
            report_model_failure(
                running,
                format!("model switch failed: invalid request: {error}"),
            );
            return;
        }
    };
    // `config.apply` is a command, so the client requires a key and inserts it
    // into the params; the daemon answers a resend idempotently.
    let Ok(key) = fresh_key() else {
        report_model_failure(
            running,
            "model switch failed: bad idempotency key".to_string(),
        );
        return;
    };
    let error = match running
        .sender
        .request("config.apply", params, Some(key))
        .await
    {
        Ok(Ok(_)) => {
            running.state.show_note(
                NoteKind::Info,
                success_note(provider_id, model, env_override),
            );
            return;
        }
        Ok(Err(error)) => model_switch_failure_note(&error),
        Err(_) => model_switch_failure_note(&rsia_client::ClientError::Closed),
    };
    report_model_failure(running, error);
}

/// Reports one failed switch: the transient status note plus a transcript card
/// that keeps the whole text.
///
/// The note row truncates an actionable instruction such as "rerun
/// `rsia config apply`" at a narrow width, so the card carries the same text
/// verbatim (spec 60.17 §3.3: the failure is visible, file unchanged).
fn report_model_failure(running: &mut Running, text: String) {
    running.state.show_note(NoteKind::Error, text.clone());
    running.state.notes.push(LocalCard {
        lines: vec![text],
        anchor_seq: None,
    });
}

/// The success note, spelling out that an env override still wins.
fn success_note(provider_id: &str, model: &str, env_override: bool) -> String {
    if env_override {
        format!("default model {provider_id}/{model}; RSIA_MODEL_* still overrides it")
    } else {
        format!("default model {provider_id}/{model}; applies to the next turn")
    }
}

/// Sends the current draft, if a submit is not already in flight.
fn submit_draft(running: &mut Running) -> InputEffect {
    submit_text(running, running.editor.text().to_string())
}

/// Sends `text` as one user turn, if a submit is not already in flight.
fn submit_text(running: &mut Running, text: String) -> InputEffect {
    clear_editor_selection(running);
    running.history.stop();
    match rsia_command::parse(&text) {
        Ok(rsia_command::CommandInput::Command(parsed)) => {
            InputEffect::Command(OwnedCommand::from(parsed))
        }
        Ok(rsia_command::CommandInput::Literal(literal)) => send_text(running, literal.to_string()),
        Ok(rsia_command::CommandInput::Text(text)) => {
            let names = if running.state.skills_available {
                running.state.skills.as_slice()
            } else {
                &[]
            };
            if let Some((name, rest)) = rsia_command::skill_invocation(text, names) {
                let instruction = rest.trim();
                if instruction.is_empty() {
                    running.editor.set_text(format!("/{name} "));
                    running.sync_draft();
                    running
                        .state
                        .show_note(NoteKind::Info, "enter an instruction");
                    return InputEffect::Draw;
                }
                return send_prompt(running, skill_prompt(&name, instruction), text.to_string());
            }
            match rsia_command::parse_bang(text) {
                rsia_command::BangInput::Text => send_text(running, text.to_string()),
                rsia_command::BangInput::Execute(command) => {
                    submit_shell(running, command.to_string(), text.to_string())
                }
                rsia_command::BangInput::Usage => {
                    running.state.show_note(NoteKind::Info, "Usage: !<command>");
                    InputEffect::Unchanged
                }
                rsia_command::BangInput::ContextExcluded => {
                    running.state.show_note(
                        NoteKind::Info,
                        "Context exclusion is not available; use !<command>.",
                    );
                    InputEffect::Unchanged
                }
            }
        }
        Err(error) => {
            running.state.show_note(NoteKind::Error, error.to_string());
            InputEffect::Unchanged
        }
    }
}

/// Starts one local `!cmd` run without touching the model turn.
fn submit_shell(running: &mut Running, command: String, recall: String) -> InputEffect {
    clear_editor_selection(running);
    running.history.stop();
    if !shell::begin_submit(&mut running.state, command.clone(), recall.clone()) {
        running
            .state
            .show_note(NoteKind::Submit, "a shell command is already running");
        return InputEffect::Unchanged;
    }
    // The run is the user asking to see the latest output; the card is
    // anchored at the watermark and may still sit above the window (spec 147
    // §4.6, spec 237 §5).
    running.state.transcript_scroll = 0;
    running.history.push(recall);
    running.editor.clear();
    running.sync_draft();
    running.sender.shell_exec(command);
    InputEffect::Draw
}

/// Sends `text` as one user turn, if a submit is not already in flight.
fn send_text(running: &mut Running, text: String) -> InputEffect {
    send_prompt(running, text.clone(), text)
}

/// Sends `prompt`, but keeps `recall` in history and strips it on receipt.
///
/// A skill invocation submits an expanded prompt while the editor holds the command line,
/// so the text to send and the text to recall are different.
fn send_prompt(running: &mut Running, prompt: String, recall: String) -> InputEffect {
    if running.pending_submit.is_some() {
        return InputEffect::Unchanged;
    }
    if running.attachments_uploading > 0 {
        running.state.show_note(
            NoteKind::Submit,
            "waiting for the attachment upload to finish",
        );
        return InputEffect::Unchanged;
    }
    // Marker reconciliation (spec 70.3 §3 rule 2): a staged attachment rides
    // the turn while its editor marker is still in the prompt text; `/attach`
    // stages (marker-less) always ride.
    running.pending_attachments.retain(|staged| {
        staged
            .marker
            .as_ref()
            .is_none_or(|marker| prompt.contains(marker))
    });
    // @-mentions (spec 70.3 §3 rule 3): resolve, stage, and defer the submit
    // until the uploads drain; the stash re-enters through the notices. The
    // continuation itself skips resolution so the same tokens cannot loop.
    if !running.mention_submit_in_flight && resolve_mentions(running, &prompt) {
        return InputEffect::Unchanged;
    }
    match submit_decision(&running.state.connection, &prompt) {
        SubmitDecision::Empty => InputEffect::Unchanged,
        SubmitDecision::NotReady => {
            running.state.show_note(NoteKind::Error, "not ready");
            InputEffect::Unchanged
        }
        SubmitDecision::Send(text) => {
            let mut content = vec![ContentBlock::Text { text: text.clone() }];
            content.extend(
                running
                    .pending_attachments
                    .iter()
                    .map(|staged| staged.prepared.content_block()),
            );
            let attachments: Vec<rsia_protocol::BlobRef> = running
                .pending_attachments
                .iter()
                .map(|staged| staged.prepared.blob.clone())
                .collect();
            let add_dirs = read_dir_params(&running.pending_attachments);
            let message = match SessionMessage::new(
                MessageId::new(),
                MessageRole::User,
                content,
                MessageSource {
                    producer: PRODUCER.into(),
                    form: None,
                },
                None,
                false,
                now_timestamp(),
            ) {
                Ok(message) => message,
                Err(error) => {
                    running
                        .state
                        .show_note(NoteKind::Submit, format!("submit failed: {error}"));
                    return InputEffect::Unchanged;
                }
            };
            let Ok(key) = fresh_key() else {
                running
                    .state
                    .show_note(NoteKind::Submit, "submit failed: bad idempotency key");
                return InputEffect::Unchanged;
            };
            running.pending_submit = Some(PendingSubmit {
                recall: recall.clone(),
                message_id: message.id,
                unconfirmed: false,
                window_epoch: running.window_epoch,
            });
            if running.step_started_at.is_none() {
                running.start_step(TokioInstant::now(), None);
            }
            // A submitted prompt is user history, so Up can recall it after
            // the editor clears on the daemon's receipt.
            running.history.push(recall);
            running.sender.submit(message, attachments, add_dirs, key);
            // A submitted turn is the user asking to see their own message: the
            // viewport returns to the newest output and follows again
            // (spec 237, 60.5 §3.4). Already following draws nothing.
            if running.state.transcript_scroll == 0 {
                InputEffect::Unchanged
            } else {
                running.state.transcript_scroll = 0;
                InputEffect::Draw
            }
        }
    }
}

/// Executes one parsed command and applies its effect to the view.
///
/// A successful local command clears the editor and `state.draft`; a failure
/// shows a one-line note and leaves both untouched, so the user can correct
/// the input. The exception is a session switch: its draft survives until the
/// switch succeeds, so a failed `/new` or `/resume` keeps the typed line.
async fn run_owned_command(running: &mut Running, command: OwnedCommand) -> InputOutcome {
    // A pattern binding copies the identity before `execute` borrows the view.
    let Running { client_id, .. } = &*running;
    let current_client_id = *client_id;
    let width =
        with_last_frame_geometry(|geometry| geometry.map_or(80, |geometry| geometry.area.width));
    let model = CommandModel {
        state: &running.state,
        replay_active: running.projection.replay_active(),
        client_id: current_client_id,
        width,
    };
    let result = execute(command, &model, &running.sender).await;
    let effect = match result {
        Ok(effect) => effect,
        Err(error) => {
            running.state.show_note(NoteKind::Error, error.note());
            return InputOutcome::Continue;
        }
    };

    let keeps_draft = matches!(
        effect,
        CommandEffect::SwitchSession(_)
            | CommandEffect::OpenSessionPicker(_)
            | CommandEffect::OpenModelPicker(_)
            | CommandEffect::SessionEffortSwitch { .. }
            | CommandEffect::SessionModelAliasSwitch { .. }
            | CommandEffect::SubmitPrompt { .. }
    );
    match effect {
        CommandEffect::Attach { prepared } => {
            stage_prepared(running, prepared, None, false);
        }
        CommandEffect::OpenHelp => {
            running.state.show_help();
        }
        CommandEffect::OpenPanel(content) => {
            running.state.open_panel(content);
        }
        CommandEffect::OpenTodoPanel => {
            running.state.show_todos();
        }
        CommandEffect::OpenTrustPrompt { current } => {
            // Opening resets the picker scroll, so this runs once per
            // `/trust`, never once per frame.
            let workspace = running.state.session.workspace_id.to_string();
            if !running.state.show_trust_prompt(&workspace, current) {
                running
                    .state
                    .show_note(NoteKind::Error, "terminal too small for the trust prompt");
            }
        }
        CommandEffect::OpenWriteAuthPrompt { status } => {
            let workspace = running.state.session.workspace_id.to_string();
            if !running.state.show_write_auth_prompt(&workspace, &status) {
                running.state.show_note(
                    NoteKind::Error,
                    "terminal too small for the workspace write prompt",
                );
            }
        }
        CommandEffect::AppendCard(card) => running.state.notes.push(card),
        CommandEffect::OpenSessionPicker(page) => {
            open_picker(&mut running.state, page, now_ms());
        }
        CommandEffect::OpenModelPicker(catalog) => {
            // The picker already fetched the catalogue; reuse it so a failed
            // attach-time seed is repaired by opening `/model` (spec 70.2 §3
            // rule 4).
            running.model_catalog = Some(catalog.clone());
            open_model_picker(&mut running.state, catalog);
        }
        CommandEffect::OpenEffortPicker(data) => {
            open_effort_picker(&mut running.state, data);
        }
        CommandEffect::SessionModelAliasSwitch { alias } => {
            // A direct `/model <alias>` switch has no picker and no local card;
            // the daemon resolves the alias and owns every check. The draft
            // clears only once the switch applied, so a failure keeps the
            // typed line for a retry (spec 150 §3.3).
            if switch_session_model_alias(running, &alias).await {
                running.editor.clear();
                running.sync_draft();
            }
            return InputOutcome::Continue;
        }
        CommandEffect::SessionEffortSwitch { effort } => {
            // A direct `/effort <level>` switch has no picker and no local
            // card; the draft clears only once the daemon applied the level,
            // so a failure keeps the typed line for a retry (spec 60.20.1
            // §3.4).
            if switch_session_effort(running, &effort).await {
                running.editor.clear();
                running.sync_draft();
            }
            return InputOutcome::Continue;
        }
        CommandEffect::ThemeSwitch { explicit } => {
            // `None` is `auto`: it clears the explicit choice so the detected
            // mode wins again (spec 60.22).
            theme::apply(explicit, ThemeSource::Session);
            // The install bumps the theme revision; the full redraw that
            // follows `run_owned_command` picks up the new palette.
        }
        CommandEffect::SwitchSession(target) => {
            let created = target.created;
            let session_id = target.session_id;
            return match running.switch_to(target).await {
                Ok(()) => InputOutcome::Rebind,
                Err(reason) => {
                    // The typed line survives a failed switch, so the user can
                    // retry without retyping `/new` or `/resume`.
                    running.state.show_note(
                        NoteKind::Error,
                        switch_failure_note(created, session_id, &reason),
                    );
                    InputOutcome::Continue
                }
            };
        }
        CommandEffect::Exit => return InputOutcome::Exit(0),
        CommandEffect::Copy { text, format } => {
            running.copy_text(&text, format);
        }
        CommandEffect::Notice(text) => {
            running.state.show_note(NoteKind::Info, text);
        }
        CommandEffect::SubmitPrompt { prompt, recall } => {
            send_prompt(running, prompt, recall);
        }
    }
    if !keeps_draft {
        running.editor.clear();
        running.sync_draft();
    }
    InputOutcome::Continue
}

/// Opens the picker on `page`, closing any lower content layer.
///
/// The picker is modal: a fresh list replaces whatever panel was showing and
/// clears a stale status note left by an earlier failure. A terminal too short
/// for a panel leaves the picker closed.
fn open_picker(state: &mut TuiState, page: Page<rsia_protocol::SessionSummary>, opened_at: i64) {
    if !crate::view::panel::can_open() {
        return;
    }
    state.picker.open_page(page, opened_at);
    state.model_picker.close();
    state.effort_picker.close();
    state.panel.close();
    state.copy.mode = CopyMode::Off;
    state.copy.clear();
    state.clear_note_all();
}

/// Opens the model picker on `catalog`, closing every lower content layer.
///
/// Like the session picker, the model list is modal: it replaces Help, Todo,
/// the note, completion, and copy mode, so no stale layer survives underneath.
fn open_model_picker(state: &mut TuiState, catalog: rsia_protocol::ModelCatalogView) {
    let pair = state.session_model.pair().cloned();
    state
        .model_picker
        .open_catalog_with_override(catalog, pair.as_ref());
    state.effort_picker.close();
    state.picker.close();
    state.panel.close();
    state.clear_note_all();
    completion::dismiss(state);
    state.copy.mode = CopyMode::Off;
    state.copy.clear();
}

/// Opens the effort picker, closing every lower content layer.
///
/// The effort list and the model list are siblings: opening one closes the
/// other, so only one picker layer is ever open (spec 60.20 §3.3).
fn open_effort_picker(state: &mut TuiState, data: crate::view::EffortPickerData) {
    if !crate::view::panel::can_open() {
        return;
    }
    state.effort_picker.open_data(data);
    state.model_picker.close();
    state.picker.close();
    state.panel.close();
    state.clear_note_all();
    completion::dismiss(state);
    state.copy.mode = CopyMode::Off;
    state.copy.clear();
}

/// Fetches the next page into the open picker.
///
/// A failure keeps the picker open with every item already loaded and turns
/// the bottom row into a retry marker; the cursor is left untouched so the
/// next `Down` on the last row asks for the same page again.
async fn load_more_sessions(running: &mut Running, cursor: Cursor) -> InputOutcome {
    let Ok(params) = session_list_params(running.state.session.agent_id.clone(), Some(cursor))
    else {
        running.state.picker.loading_more = false;
        running.state.picker.load_more_failed = true;
        running
            .state
            .show_note(NoteKind::Paging, LOAD_MORE_FAILED_NOTE);
        return InputOutcome::Continue;
    };
    let reply = running.sender.request("session.list", params, None);
    let page = match reply.await {
        Ok(Ok(value)) => decode_session_page(value).ok(),
        Ok(Err(_)) | Err(_) => None,
    };
    let Some(page) = page else {
        running.state.picker.loading_more = false;
        running.state.picker.load_more_failed = true;
        running
            .state
            .show_note(NoteKind::Paging, LOAD_MORE_FAILED_NOTE);
        return InputOutcome::Continue;
    };
    if running.state.picker.open {
        running.state.picker.items.extend(page.items);
        running.state.picker.next_cursor = page.next_cursor;
        running.state.picker.has_more = page.has_more;
        running.state.picker.loading_more = false;
        running.state.picker.load_more_failed = false;
        running.state.clear_note(NoteKind::Paging);
    }
    InputOutcome::Continue
}

/// Closes every interactive layer below an arriving exclusive modal
/// (spec 60.15 §3.6). Replay nodes stay loaded: they are already-applied
/// projection state, not an interactive layer.
fn close_lower_layers_for_approval(state: &mut TuiState) {
    state.panel.close();
    state.picker.close();
    state.model_picker.close();
    completion::dismiss(state);
    state.copy.mode = CopyMode::Off;
    state.copy.clear();
}

/// Applies one branch of the Escape ladder.
fn handle_escape(running: &mut Running, step: EscapeStep) -> InputEffect {
    match step {
        EscapeStep::DenyApproval => handle_approval(running, ApprovalKey::Deny, None),
        EscapeStep::CancelReplay => InputEffect::Restart,
        step @ (EscapeStep::CloseOverlay | EscapeStep::Nothing) => {
            match apply_view_action(&mut running.state, Action::Escape(step)) {
                ViewEffect::Redraw => InputEffect::Draw,
                ViewEffect::Unchanged | ViewEffect::LoopOwned => InputEffect::Unchanged,
            }
        }
        EscapeStep::CancelTurn => {
            running.sender.cancel();
            running.state.show_note(NoteKind::Action, "Interrupting...");
            InputEffect::Draw
        }
        EscapeStep::CancelShell => {
            if let Some(shell::ShellEffect::SendCancel(run_id)) =
                shell::cancel_requested(&mut running.state)
            {
                running.sender.shell_cancel(run_id);
                running.state.show_note(NoteKind::Action, "Interrupting...");
            }
            InputEffect::Draw
        }
        EscapeStep::ClearDraft => {
            if running.editor.text().is_empty() {
                return InputEffect::Unchanged;
            }
            running.history.push(running.editor.text().to_string());
            running.editor.clear();
            running.sync_draft();
            InputEffect::Draw
        }
    }
}

/// Up/Down inside the composer:
///
/// - An empty draft recalls history: Up older, Down newer.
/// - A non-empty draft always moves the cursor, one visual line per press.
///   At the top/bottom edge it moves to the visual line start/end.
fn handle_vertical_key(running: &mut Running, up: bool) -> InputEffect {
    let Some(width) = crate::view::last_editor_rect().map(|rect| usize::from(rect.width)) else {
        return recall_history(running, up);
    };
    clear_editor_selection(running);
    let (row, rows) = crate::view::editor_vertical_position(
        running.editor.text(),
        running.editor.cursor_chars(),
        width,
    );
    let on_first = row == 0;
    let on_last = row.saturating_add(1) >= rows;

    if up {
        if running.editor.text().is_empty() {
            return recall_history(running, true);
        }
        if on_first {
            return move_to_visual_line_edge(running, width, true);
        }
        return move_visual(running, width, -1);
    }
    if running.editor.text().is_empty() {
        return recall_history(running, false);
    }
    if on_last {
        return move_to_visual_line_edge(running, width, false);
    }
    move_visual(running, width, 1)
}

/// Moves the cursor one visual row while keeping its display column.
fn move_visual(running: &mut Running, width: usize, delta: isize) -> InputEffect {
    let cursor = running.editor.cursor_chars();
    let Some(target) =
        crate::view::editor_vertical_offset(running.editor.text(), cursor, width, delta)
    else {
        return InputEffect::Unchanged;
    };
    running.editor.set_cursor_chars(target);
    running.sync_draft();
    let _ = running.clear_selection_if_any();
    InputEffect::Draw
}

/// Moves to the start or end of the current visual line.
fn move_to_visual_line_edge(running: &mut Running, width: usize, start: bool) -> InputEffect {
    let cursor = running.editor.cursor_chars();
    let (line_start, line_end) =
        crate::view::editor_line_bounds(running.editor.text(), cursor, width);
    let target = if start { line_start } else { line_end };
    if target == cursor {
        return InputEffect::Unchanged;
    }
    running.editor.set_cursor_chars(target);
    running.sync_draft();
    let _ = running.clear_selection_if_any();
    InputEffect::Draw
}

/// Moves through prompt history; `up` selects an older prompt.
fn recall_history(running: &mut Running, up: bool) -> InputEffect {
    clear_editor_selection(running);
    let current = running.editor.text().to_string();
    let replacement = if up {
        running.history.older(&current)
    } else {
        running.history.newer()
    };
    let Some(text) = replacement else {
        return InputEffect::Unchanged;
    };
    running.editor.set_text(text);
    running.sync_draft();
    // Recalling a prompt edits the draft, so it clears the selection like any
    // other input (spec 60.13 §3.8, AC-9).
    running.clear_selection_if_any();
    InputEffect::Draw
}

/// One key activation: the resolved chord and what kind of event produced it.
///
/// The Escape ladder has no chord, so its denial activation is `None`.
#[derive(Debug, Clone, Copy)]
struct Activation {
    chord: KeyChord,
    kind: KeyEventKind,
}

/// Sends one approval decision or moves the focus.
fn handle_approval(
    running: &mut Running,
    key: ApprovalKey,
    activation: Option<Activation>,
) -> InputEffect {
    if running.approval_in_flight.is_some() {
        return InputEffect::Unchanged;
    }
    let Some(interaction) = running.state.page.facts.pending_interaction.as_ref() else {
        return InputEffect::Unchanged;
    };
    let interaction_id = interaction.id.clone();
    let project_available = can_remember(interaction);
    let session_available = can_remember_session(interaction);
    let Ok(approval_id) = ApprovalId::parse(&interaction_id) else {
        running
            .state
            .show_note(NoteKind::Error, "approval id invalid");
        return InputEffect::Draw;
    };
    let now = TokioInstant::now();
    let chord = activation.map(|activation| activation.chord);
    let target = match key {
        ApprovalKey::FocusNext => {
            running.state.approval.focus = running
                .state
                .approval
                .focus
                .next(project_available, session_available);
            return InputEffect::Draw;
        }
        ApprovalKey::FocusPrev => {
            running.state.approval.focus = running
                .state
                .approval
                .focus
                .prev(project_available, session_available);
            return InputEffect::Draw;
        }
        // A held or repeated key never decides; only a fresh press may.
        _ if activation.is_some_and(|activation| activation.kind != KeyEventKind::Press) => {
            return InputEffect::Unchanged;
        }
        // The same chord pressed twice inside one debounce window counts once.
        _ if chord.is_some_and(|chord| !running.approval_press.allows(chord, now)) => {
            return InputEffect::Unchanged;
        }
        ApprovalKey::AllowOnce => ApprovalFocus::AllowOnce,
        ApprovalKey::AllowSession => ApprovalFocus::AllowSession,
        ApprovalKey::AllowProject => ApprovalFocus::AllowProject,
        ApprovalKey::Deny => ApprovalFocus::Deny,
        ApprovalKey::Accept => running.state.approval.focus,
    };
    if target == ApprovalFocus::AllowSession && !session_available {
        return InputEffect::Unchanged;
    }
    if target == ApprovalFocus::AllowProject && !project_available {
        return InputEffect::Unchanged;
    }
    running.state.approval.focus = target;
    match target {
        ApprovalFocus::AllowOnce => {
            running.send_approval(approval_id, ApprovalDecision::Allow, None, chord);
        }
        ApprovalFocus::AllowSession => {
            running.send_approval(
                approval_id,
                ApprovalDecision::Allow,
                Some(ApprovalGrantScope::Session),
                chord,
            );
        }
        ApprovalFocus::AllowProject => {
            running.send_approval(
                approval_id,
                ApprovalDecision::Allow,
                Some(ApprovalGrantScope::Project),
                chord,
            );
        }
        ApprovalFocus::Deny => {
            running.send_approval(approval_id, ApprovalDecision::Deny, None, chord);
        }
    }
    InputEffect::Draw
}

/// Ctrl-C: cancel an active turn first, then exit on a quick second press.
///
/// The armed watchdog deadline classifies the next press only; the loop never
/// exits on a timer. Without a watchdog (a driver-only loop) the recorded
/// press instant plays the same role.
fn handle_ctrl_c(running: &mut Running, watchdog: Option<&ExitWatchdog>) -> InputEffect {
    // A selection makes Ctrl-C a copy, not an interrupt: the turn keeps
    // running and the exit window is never armed (spec 60.13 §3.5 rule 4).
    if running.state.copy.has_selection() {
        return with_last_frame_geometry(|frame| match frame {
            None => InputEffect::Unchanged,
            // `copy_range` reports an empty range itself; a vanished node has
            // no range left, so the selection is cleared instead of leaving a
            // highlight that can never be copied.
            Some(frame) if running.state.copy.normalized(&frame.rows).is_none() => {
                clear_selection(running)
            }
            Some(frame) => copy_range(running, frame),
        });
    }
    if running.state.page.facts.active_turn.is_none() {
        return InputEffect::Quit;
    }
    let within_window = match watchdog {
        Some(watchdog) => watchdog.within_cancel_window(),
        None => running.last_cancel.is_some_and(|last| {
            TokioInstant::now().saturating_duration_since(last) < CANCEL_EXIT_WINDOW
        }),
    };
    if within_window {
        if let Some(watchdog) = watchdog {
            watchdog.exit_now();
        }
        // Only one exit path runs: the forced path is 130, the graceful one 0.
        return InputEffect::ForceExit;
    }
    // First press, or a press after the window: cancel and re-arm.
    running.sender.cancel();
    running.last_cancel = Some(TokioInstant::now());
    running.state.show_note_for(
        NoteKind::Action,
        "press ctrl-c again to exit",
        CANCEL_EXIT_WINDOW,
    );
    if let Some(watchdog) = watchdog {
        watchdog.arm();
    }
    InputEffect::Draw
}

/// Whether the latest replay window has been fully applied.
fn replay_window_covered(running: &Running) -> bool {
    match running.last_window {
        Some(window) => {
            window.replayed_through == 0 || running.state.page.last_seq >= window.replayed_through
        }
        None => false,
    }
}

/// Whether a page still has older nodes to fetch.
fn page_has_more(page: &UiPage) -> bool {
    page.has_more && page.next_before_seq.is_some()
}

/// Finish a pending submission: clear the submitted prefix and keep later text.
///
/// Returns the taken submission so a caller can keep its recall text, which is
/// the only copy of a queued draft outside the editor.
fn complete_submit(running: &mut Running) -> Option<PendingSubmit> {
    let pending = running.pending_submit.take()?;
    running.state.clear_note(NoteKind::Submit);
    running.pending_attachments.clear();
    if let Some(rest) = running.editor.text().strip_prefix(pending.recall.as_str()) {
        // The user may have typed while the request was in flight, so remove
        // only the submitted prefix and keep the rest.
        let rest = rest.to_string();
        running.editor.set_text(rest);
        running.sync_draft();
    }
    Some(pending)
}

/// Spawns one blocking clipboard read for the paste action (spec 70.1 §4).
///
/// The loop never blocks on the read: the result comes back through
/// [`Running::paste_outbox`] and applies in its own `select!` arm.
fn spawn_paste_read(running: &mut Running, explicit: bool) -> InputEffect {
    let reader = running.clipboard_reader.clone();
    let outbox = running.paste_outbox.clone();
    tokio::task::spawn_blocking(move || {
        let result = reader.read_paste();
        let _ = outbox.send(PasteOutcome { explicit, result });
    });
    InputEffect::Unchanged
}

/// What the session's current model declares about image input
/// (spec 70.2 §3 rule 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VisionGate {
    /// The model declares `vision`.
    Allowed,
    /// The catalogue names the model, but it declares no `vision`.
    Undeclared,
    /// No catalogue is cached, so the declaration is unknown.
    Unknown,
}

/// Reads the session model's declaration from the cached catalogue.
///
/// The lookup uses the session override's `(provider, model)` when one exists,
/// falling back to the catalogue's deployment pair.
fn model_vision_gate(running: &Running) -> VisionGate {
    let Some(catalog) = running.model_catalog.as_ref() else {
        return VisionGate::Unknown;
    };
    let pair = running.state.session_model.pair().cloned().or_else(|| {
        catalog
            .current
            .as_ref()
            .map(|choice| (choice.provider_id.clone(), choice.model.clone()))
    });
    let Some((provider_id, model)) = pair else {
        return VisionGate::Undeclared;
    };
    let Some(choice) = catalog
        .choices
        .iter()
        .find(|choice| choice.provider_id == provider_id && choice.model == model)
    else {
        return VisionGate::Undeclared;
    };
    if choice
        .capabilities
        .iter()
        .any(|capability| capability == "vision")
    {
        VisionGate::Allowed
    } else {
        VisionGate::Undeclared
    }
}

/// Whether one paste result carries anything that needs a vision model.
fn paste_wants_images(result: &PasteResult) -> bool {
    match result {
        PasteResult::Files { staged, .. } => staged
            .iter()
            .any(|item| matches!(item, Ok(prepared) if prepared.mime.starts_with("image/"))),
        PasteResult::Image(_) => true,
        PasteResult::Text(_) | PasteResult::Empty => false,
    }
}

/// Stages attachments or inserts text from one paste result; returns whether
/// the screen changed.
fn apply_paste_result(running: &mut Running, explicit: bool, result: PasteResult) -> bool {
    // The capability gate: an image paste on a model without a declared
    // `vision` capability is refused whole, so no bytes upload into a
    // placeholder the model can never read (spec 70.2 §3 rule 4).
    if paste_wants_images(&result) {
        match model_vision_gate(running) {
            VisionGate::Allowed => {}
            VisionGate::Undeclared => {
                return running.state.show_note(
                    NoteKind::Error,
                    "model has no declared vision; switch models or declare capabilities = [\"tools\", \"vision\"]; paste abandoned",
                );
            }
            VisionGate::Unknown => {
                return running.state.show_note(
                    NoteKind::Error,
                    "model capabilities unavailable; open /model to retry; paste abandoned",
                );
            }
        }
    }
    let mut changed = false;
    match result {
        PasteResult::Files {
            staged,
            ignored_more,
        } => {
            for item in staged {
                changed |= match item {
                    Ok(prepared) => {
                        let marker = next_marker(running, &prepared);
                        stage_prepared(running, prepared, Some(marker), true)
                    }
                    Err(message) => running
                        .state
                        .show_note(NoteKind::Error, format!("attach failed: {message}")),
                };
            }
            if ignored_more > 0 {
                changed |= running
                    .state
                    .show_note(NoteKind::Info, format!("{ignored_more} more files ignored"));
            }
        }
        PasteResult::Image(Ok(prepared)) => {
            let marker = next_marker(running, &prepared);
            changed = stage_prepared(running, prepared, Some(marker), false);
        }
        PasteResult::Image(Err(message)) => {
            changed = running
                .state
                .show_note(NoteKind::Error, format!("attach failed: {message}"));
        }
        PasteResult::Text(text) => {
            // The same guards as a bracketed paste: a modal or copy mode
            // owns the input, and the text insert must not race it.
            if running.state.page.facts.pending_interaction.is_none()
                && running.state.copy.mode != CopyMode::Keyboard
            {
                running.editor.insert_paste(&text);
                clear_editor_selection(running);
                running.history.stop();
                running.sync_draft();
                running.clear_selection_if_any();
                changed = true;
            }
        }
        PasteResult::Empty if explicit => {
            changed = running
                .state
                .show_note(NoteKind::Info, "nothing to paste on clipboard");
        }
        PasteResult::Empty => {}
    }
    changed
}

/// Auto-submits the stashed @-mention prompt once its uploads drained
/// (spec 70.3 §3 rule 3); the stash re-enters the normal send path.
fn submit_pending_mentions(running: &mut Running) {
    if running.attachments_uploading == 0
        && !running.mention_submit_in_flight
        && let Some((prompt, recall)) = running.pending_mention_prompt.take()
    {
        running.mention_submit_in_flight = true;
        send_prompt(running, prompt, recall);
        running.mention_submit_in_flight = false;
    }
}

/// Resolves `@path` tokens in the prompt into staged uploads.
///
/// Returns whether at least one upload was staged: the caller then defers the
/// submit, and the notices auto-submit the stashed prompt once the queue
/// drains (spec 70.3 §3 rule 3). Images on a model without a declared
/// `vision` capability are dropped with a note (spec 70.2 §3 rule 4).
fn resolve_mentions(running: &mut Running, prompt: &str) -> bool {
    let mentions = parse_mentions(prompt);
    if mentions.is_empty() {
        return false;
    }
    let mut staged_any = false;
    let mut dropped_images = 0usize;
    for path in &mentions {
        let prepared = match rsia_client::attachment::prepare_path(std::path::Path::new(path)) {
            Ok(prepared) => prepared,
            Err(error) => {
                running
                    .state
                    .show_note(NoteKind::Error, format!("attach failed: {error}"));
                continue;
            }
        };
        if prepared.mime.starts_with("image/") && model_vision_gate(running) != VisionGate::Allowed
        {
            dropped_images += 1;
            continue;
        }
        stage_prepared(running, prepared, None, true);
        staged_any = true;
    }
    if dropped_images > 0 {
        running.state.show_note(
            NoteKind::Error,
            format!("model has no declared vision; {dropped_images} @-image dropped"),
        );
    }
    if staged_any {
        running.pending_mention_prompt = Some((prompt.to_string(), prompt.to_string()));
    }
    staged_any
}

/// The `@path` tokens in `prompt`: an `@` at the start of the draft or right
/// after whitespace, running to the next whitespace (spec 70.3 §3 rule 3).
fn parse_mentions(prompt: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (index, _) in prompt.match_indices('@') {
        if index > 0 && !prompt[..index].ends_with(char::is_whitespace) {
            continue;
        }
        let rest = &prompt[index + 1..];
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        if end == 0 {
            continue;
        }
        out.push(rest[..end].to_string());
    }
    out
}

/// Stages one prepared attachment for upload; the staged entry goes into
/// `pending_attachments` up front so a failure can remove it by name
/// (spec 70.3 §3 rule 2).
fn stage_prepared(
    running: &mut Running,
    prepared: rsia_client::attachment::PreparedAttachment,
    marker: Option<String>,
    read_root: bool,
) -> bool {
    running.attachments_uploading += 1;
    running
        .state
        .show_note(NoteKind::Submit, format!("uploading {}", prepared.name));
    running.pending_attachments.push(StagedAttachment {
        marker,
        read_root,
        prepared: prepared.clone(),
    });
    running.sender.upload_attachment(prepared);
    true
}

/// The distinct read roots the staged explicit attachments contribute.
fn read_dir_params(pending: &[StagedAttachment]) -> Vec<AddDirParams> {
    let roots: BTreeSet<&PathBuf> = pending
        .iter()
        .filter(|staged| staged.read_root)
        .filter_map(|staged| staged.prepared.source.as_ref())
        .collect();
    roots
        .into_iter()
        .map(|path| AddDirParams {
            path: path.to_string_lossy().into_owned(),
            write: false,
        })
        .collect()
}

/// The next editor marker for one prepared attachment: `[image:N]` for
/// images, `[file:N]` otherwise (spec 70.3 §3 rule 1).
fn next_marker(
    running: &mut Running,
    prepared: &rsia_client::attachment::PreparedAttachment,
) -> String {
    running.marker_seq += 1;
    let kind = if prepared.mime.starts_with("image/") {
        "image"
    } else {
        "file"
    };
    format!("[{kind}:{}]", running.marker_seq)
}

/// Applies every notice in `notices`; returns whether any changed the screen.
fn apply_notices(running: &mut Running, notices: impl IntoIterator<Item = SessionNotice>) -> bool {
    let mut redraw = false;
    for notice in notices {
        redraw |= notice_needs_redraw(&notice);
        apply_notice(running, notice);
    }
    redraw
}

/// Shows the note for a closed notice channel; returns whether it changed the
/// screen.
fn report_notices_closed(running: &mut Running) -> bool {
    running.state.show_note(NoteKind::Info, SESSION_CLOSED)
}

/// Whether one notice changes what the user sees.
///
/// The model catalogue only feeds the paste gate and may not force a frame.
/// The skill and MCP counts are drawn in the top bar, so their notices must.
fn notice_needs_redraw(notice: &SessionNotice) -> bool {
    !matches!(notice, SessionNotice::ModelsListed(_))
}

/// Everything the catch-up notice poll found.
#[derive(Debug, Default)]
struct NoticesDrained {
    /// Notices received, in arrival order.
    notices: Vec<SessionNotice>,
    /// The channel closed during this poll.
    closed: bool,
}

/// Drains every notice already queued without awaiting.
///
/// The catch-up inner loop calls this so a continuously ready event queue
/// cannot starve the notices arm (p186 §1.2). A closed channel is reported
/// once: later calls return an empty batch while `open` is false.
fn try_drain_notices(
    notices: &mut mpsc::Receiver<SessionNotice>,
    open: &mut bool,
) -> NoticesDrained {
    if !*open {
        return NoticesDrained::default();
    }
    let mut drained = NoticesDrained::default();
    while drained.notices.len() < NOTICE_BATCH_MAX {
        match notices.try_recv() {
            Ok(notice) => drained.notices.push(notice),
            Err(mpsc::error::TryRecvError::Empty) => break,
            Err(mpsc::error::TryRecvError::Disconnected) => {
                *open = false;
                drained.closed = true;
                break;
            }
        }
    }
    drained
}

/// Applies one notice from the session actor.
fn apply_notice(running: &mut Running, notice: SessionNotice) {
    match notice {
        SessionNotice::ShellStarted(run_id) => {
            shell::started(&mut running.state, run_id.to_string());
        }
        SessionNotice::ShellStartFailed { code, reason } => {
            if let Some(shell::ShellEffect::RestoreDraft(recall)) =
                shell::start_failed(&mut running.state, code, &reason)
                && running.editor.text().is_empty()
            {
                running.editor.set_text(recall);
                running.sync_draft();
            }
        }
        SessionNotice::ShellCancelFailed(reason) => {
            if running.state.shell_run.is_some() {
                running
                    .state
                    .show_note(NoteKind::Error, format!("shell cancel failed: {reason}"));
            }
        }
        SessionNotice::ModelsListed(catalog) => {
            running.model_catalog = catalog;
        }
        SessionNotice::Submitted(submitted) => {
            // Only a queued receipt leaves something the client still owes the
            // user; a started or replayed turn is already in the transcript.
            if let Some(pending) = complete_submit(running)
                && submitted.disposition == Disposition::Queued
            {
                running.state.queued_inputs.push(QueuedSubmit {
                    message_id: submitted.message_id,
                    depth: submitted.queue_depth,
                    recall: pending.recall,
                });
            }
        }
        SessionNotice::AttachmentUploaded(prepared) => {
            running.attachments_uploading = running.attachments_uploading.saturating_sub(1);
            submit_pending_mentions(running);
            running
                .state
                .show_note(NoteKind::Submit, format!("Attached {}", prepared.name));
            // The marker lands at the current cursor once the bytes are
            // actually stored (spec 70.3 §3 rule 1).
            if let Some(staged) = running
                .pending_attachments
                .iter_mut()
                .find(|staged| staged.prepared.blob == prepared.blob)
            {
                if let Some(marker) = staged.marker.clone() {
                    running.editor.insert_paste(&marker);
                    running.sync_draft();
                    running.clear_selection_if_any();
                }
            } else {
                // The staged entry is gone (its marker was deleted before the
                // upload finished), so this recovery path does not grant a
                // read root: the explicit reference that justified it is no
                // longer in the prompt.
                running.pending_attachments.push(StagedAttachment {
                    marker: None,
                    read_root: false,
                    prepared: (*prepared).clone(),
                });
            }
        }
        SessionNotice::AttachmentFailed { name, reason } => {
            running.attachments_uploading = running.attachments_uploading.saturating_sub(1);
            // Remove the failed entry before an auto-submit: a failed upload
            // must not enter the turn or contribute its read root (spec 70.3
            // AC-9).
            running
                .pending_attachments
                .retain(|staged| staged.prepared.name != name);
            submit_pending_mentions(running);
            running
                .state
                .show_note(NoteKind::Error, format!("attach failed: {reason}"));
        }
        SessionNotice::SubmitFailed(note) => {
            running.pending_submit = None;
            running
                .state
                .show_note(NoteKind::Submit, format!("submit failed: {note}"));
        }
        SessionNotice::SubmitUnconfirmed(reason) => {
            if let Some(pending) = running.pending_submit.as_mut() {
                pending.unconfirmed = true;
            }
            running
                .state
                .show_note(NoteKind::Submit, format!("{UNCONFIRMED_NOTE} ({reason})"));
        }
        SessionNotice::SubmitAdjusted(note) => {
            running.state.show_note(NoteKind::Info, note);
        }
        SessionNotice::Cancelled => {
            running.state.show_note(NoteKind::Action, "cancelled");
        }
        SessionNotice::CancelFailed(reason) => {
            running
                .state
                .show_note(NoteKind::Error, format!("cancel failed: {reason}"));
        }
        SessionNotice::ApprovalSent => {
            running.state.show_note(NoteKind::Action, "approval sent");
        }
        SessionNotice::ApprovalFailed(reason) => {
            // The daemon refused the decision, so the approval is still
            // pending and the next key must be able to try again.
            running.approval_in_flight = None;
            running
                .state
                .show_note(NoteKind::Error, format!("approval failed: {reason}"));
        }
        SessionNotice::Reconnected(Ok(_)) => {
            running.state.show_note(NoteKind::Action, "reconnected");
        }
        SessionNotice::Reconnected(Err(reason)) => {
            running
                .state
                .show_note(NoteKind::Error, format!("reconnect failed: {reason}"));
        }
        SessionNotice::PageReloaded(fetched) => {
            // The rows this selection and this offset named are gone (spec
            // 60.13 §3.8, spec 237). The two receipts share this entrance, so
            // an unsupported reload resets too.
            running.clear_selection_if_any();
            running.state.transcript_scroll = 0;
            match fetched {
                PageFetch::Page(page) => {
                    running.prefetch_pending = page.has_more;
                    install_reloaded_page(&mut running.state, page);
                }
                PageFetch::Unsupported => {
                    // No page API: an empty page keeps the watermark so the
                    // replay's output starts from the bottom.
                    let last_seq = running.state.page.last_seq;
                    running.state.page = empty_like(&running.state.page);
                    running.state.page.last_seq = last_seq;
                }
            }
            running.projection.cancel_replay();
            running.reload_in_flight = false;
            if running.state.page.facts.pending_interaction.is_some() {
                close_lower_layers_for_approval(&mut running.state);
            }
        }
        SessionNotice::PageReloadFailed(reason) => {
            running
                .state
                .show_note(NoteKind::Error, format!("page reload failed: {reason}"));
            running.reload_in_flight = false;
        }
        SessionNotice::PageLoaded(PageLoad { older, fetch }) => {
            if older {
                running.older_in_flight = false;
            } else {
                running.prefetch_in_flight = false;
            }
            match fetch {
                PageFetch::Page(page) => {
                    if let Some(boundary) = merge_older(&mut running.state.page, page, running.cap)
                    {
                        running.state.show_note(
                            NoteKind::Paging,
                            format!("truncated before seq {boundary}"),
                        );
                    }
                }
                PageFetch::Unsupported if older => {
                    running
                        .state
                        .show_note(NoteKind::Paging, "load older failed");
                }
                PageFetch::Unsupported => {}
            }
        }
        SessionNotice::PageLoadFailed { older, reason: _ } => {
            if older {
                running.older_in_flight = false;
                running
                    .state
                    .show_note(NoteKind::Paging, "load older failed");
            } else {
                running.prefetch_in_flight = false;
            }
        }
        SessionNotice::SkillsListed(Some(names)) => {
            running.state.skills = names;
            running.state.skills_available = true;
        }
        SessionNotice::SkillsListed(None) => {
            // The daemon has no skills API; the names retry on reconnect, so
            // `/<name>` has no names until then.
            running.state.skills_available = false;
        }
        SessionNotice::McpCountListed(count) => {
            // `None` means the daemon has no `security.status` API, which
            // hides the segment.
            running.state.mcp_loaded = count;
        }
        SessionNotice::TrustUpdated(result) => {
            match result {
                Err(error) => {
                    running.state.show_note(
                        NoteKind::Error,
                        format!("workspace trust update failed: {error}"),
                    );
                }
                Ok(trust) => {
                    running.state.show_note(
                        NoteKind::Info,
                        format!(
                            "workspace trust: {} (applies from the next turn)",
                            trust.as_str()
                        ),
                    );
                    // The effective catalog depends on trust: a newly trusted
                    // checkout contributes its project root, so re-list for the
                    // top bar and `/<name>` (spec 251 §3.4).
                    running.sender.load_skills();
                }
            };
        }
        SessionNotice::WriteAuthorizationChanged { action, error } => {
            if let Some(error) = error {
                running.state.show_note(
                    NoteKind::Error,
                    format!("workspace write authorization update failed: {error}"),
                );
            } else {
                match action {
                    WriteAuthorizationAction::Grant => {
                        running.state.show_note(
                            NoteKind::Info,
                            "workspace write: authorized (applies from this turn)",
                        );
                    }
                    WriteAuthorizationAction::Revoke => {
                        running
                            .state
                            .show_note(NoteKind::Info, "workspace write: revoked");
                    }
                    // Only the picker's grant and revoke choices reach this
                    // notice; a status read never sends one.
                    WriteAuthorizationAction::Status => {}
                }
            }
        }
    }
}

/// Parks queued inputs the cancelled, failed, or exhausted turn never injected.
///
/// The daemon still holds them and folds them into the next turn's round 0, so
/// restoring them to the draft would duplicate them (spec 145 §3.7).
fn park_queued_inputs(running: &mut Running, envelope: &NotificationEnvelope) {
    // A `completed` turn hands its queue to a continuation and `forked` has no
    // queue to park, so only these three reasons leave input waiting.
    let terminal = envelope
        .payload
        .get("reason")
        .and_then(|reason| serde_json::from_value::<TurnEndReason>(reason.clone()).ok())
        .is_some_and(|reason| {
            matches!(
                reason,
                TurnEndReason::Cancelled | TurnEndReason::BudgetExceeded | TurnEndReason::Failed
            )
        });
    if terminal && !running.state.queued_inputs.is_empty() {
        running.state.queued_inputs.clear();
        running.state.show_note(
            NoteKind::Submit,
            "input parked; it will be sent with your next message",
        );
    }
}

/// Clears the in-flight approval once it is gone or the daemon decided it.
///
/// A rejection or timeout is observed as `approval.decided` (its `decided_by`
/// distinguishes them) and would otherwise block every key until the pending
/// interaction changed.
fn release_finished_approval(running: &mut Running, envelope: &NotificationEnvelope) {
    let Some(inflight) = running.approval_in_flight else {
        return;
    };
    let decided = envelope.method == "approval.decided"
        && envelope
            .payload
            .get("approval_id")
            .and_then(serde_json::Value::as_str)
            .and_then(|id| ApprovalId::parse(id).ok())
            == Some(inflight);
    let still_pending = running
        .state
        .page
        .facts
        .pending_interaction
        .as_ref()
        .and_then(|interaction| ApprovalId::parse(&interaction.id).ok())
        == Some(inflight);
    if decided || !still_pending {
        running.approval_in_flight = None;
    }
}

/// Applies one batch and turns a detected reload into one actor command.
///
/// Returns whether the replay just finished and whether the catch-up note was
/// newly shown. The caller draws immediately on the transition so a backlog
/// that drains without an intervening gate deadline still shows `catching up`.
fn apply_batch(running: &mut Running, batch: &[NotificationEnvelope]) -> (bool, bool) {
    running.sync_replay_window();
    running.sync_derived();
    let mut replay_finished = false;
    let mut reload_requested = false;
    for envelope in batch {
        if envelope.method == "shell.user_finished" {
            let session = running.session_id.to_string();
            let same_session = envelope
                .payload
                .get("session_id")
                .and_then(serde_json::Value::as_str)
                == Some(session.as_str());
            if same_session {
                shell::finished(&mut running.state, &envelope.payload);
            }
            continue;
        }
        let replaying = running.projection.replay_active();
        let context_built = envelope.method == "event.appended"
            && envelope
                .payload
                .get("kind")
                .and_then(serde_json::Value::as_str)
                .and_then(EventKind::from_wire)
                == Some(EventKind::ContextBuilt);
        if context_built && !replaying {
            running.begin_step(envelope.seq.unwrap_or(0));
        }
        let was_pending = running.state.page.facts.pending_interaction.is_some();
        let applied = running.projection.apply(&mut running.state, envelope);
        // The approval modal's desktop notification (spec 60.24 §3.3). The
        // pending edge is read around each envelope, so a page snapshot that
        // replaces the interaction facts cannot leave stale batch state; only
        // the live `approval.requested` frame that opened it writes.
        let interaction = running.state.page.facts.pending_interaction.as_ref();
        let pending = interaction.is_some();
        let display = interaction.and_then(|interaction| interaction.display.as_ref());
        observe_envelope(
            &mut running.notifier,
            was_pending,
            pending,
            display,
            replaying,
            envelope,
        );
        // The durable rule notice also belongs on the status row: the
        // transcript already carries it, but the row names the revoke command
        // where the next keypress is about to land (spec 45.2 §3.6). Only an
        // `approval_rule` notice is a rule note; any other notice keeps its
        // transcript row and never borrows the status row.
        if envelope.method == "notice.appended"
            && envelope
                .payload
                .get("kind")
                .and_then(serde_json::Value::as_str)
                == Some("approval_rule")
            && let Some(text) = envelope
                .payload
                .get("text")
                .and_then(serde_json::Value::as_str)
        {
            running.state.show_note(NoteKind::Action, text);
        }
        // A decision or timeout for the approval we sent releases `o`/`d`. The
        // same guard runs on the next key, but clearing here keeps the state
        // honest while the modal is still on screen.
        release_finished_approval(running, envelope);
        if !replaying {
            match envelope.method.as_str() {
                "turn.started" => {
                    running.reset_step();
                    // Fallback when an older daemon does not send
                    // `context.built`: time from the turn start, token from the
                    // first completion.
                    running.start_step(TokioInstant::now(), Some(0));
                }
                "message.completed" => {
                    // The guard keeps a late completion from reviving a step
                    // that `turn.finished` already cleared, while still
                    // settling a turn we attached to without a
                    // `turn.started`/`context.built` in the replay window.
                    if running.state.step_output_tokens.is_some()
                        || running.state.page.facts.active_turn.is_some()
                    {
                        let step = running
                            .state
                            .page
                            .facts
                            .usage
                            .as_ref()
                            .and_then(|usage| usage.step_output_tokens)
                            .unwrap_or(0);
                        running.state.step_output_tokens = Some(step);
                    }
                }
                "turn.finished" => {
                    running.reset_step();
                    park_queued_inputs(running, envelope);
                }
                _ => {}
            }
        }
        match applied {
            Step::NeedsPage => reload_requested = true,
            Step::ReplayFinished => replay_finished = true,
            Step::Applied | Step::Ignored | Step::Unknown => {}
        }
    }
    // The server echo confirms a pending submission even when the receipt was
    // lost (spec 60.8 §3.9 rule 4). Drain after the whole batch so one echo
    // clears the draft exactly once.
    for message_id in running.projection.take_user_messages() {
        if running
            .pending_submit
            .as_ref()
            .is_some_and(|pending| pending.message_id == message_id)
        {
            let _ = complete_submit(running);
        }
        // The echo proves the daemon accepted this input, so the queue marker
        // and the close-restore copy both stop applying (spec 145 §3.7).
        running
            .state
            .queued_inputs
            .retain(|queued| queued.message_id != message_id);
    }
    // An unconfirmed submit resolves on the first replay window observed
    // after it was sent, not only on a from-1 rebuild (spec 60.8 §3.9 rule 6).
    let unresolved = running
        .pending_submit
        .as_ref()
        .is_some_and(|pending| pending.unconfirmed && running.window_epoch > pending.window_epoch);
    if unresolved && !running.projection.replay_active() && replay_window_covered(running) {
        running.pending_submit = None;
        running
            .state
            .show_note(NoteKind::Submit, "submit failed: not confirmed by replay");
    }
    // One page reload per batch: a burst of page-needing events must not
    // enqueue a request per event.
    if running.state.page.facts.pending_interaction.is_some() {
        close_lower_layers_for_approval(&mut running.state);
    }
    if reload_requested && !running.reload_in_flight {
        running.reload_in_flight = true;
        running.sender.reload_page();
    }
    // A finished turn ends the double-press window.
    if running.state.page.facts.active_turn.is_none() {
        running.last_cancel = None;
    }
    (replay_finished, refresh_catching_up(running))
}

/// Mirrors the queue's depth flag into the render input.
///
/// Returns whether the loop just entered the catch-up state; the caller draws
/// one frame on that transition so the backlog cannot drain unseen.
fn refresh_catching_up(running: &mut Running) -> bool {
    let catching_up = running.queue.catching_up();
    let entered = catching_up && !running.state.catching_up;
    running.state.catching_up = catching_up;
    entered
}

/// Draws a full frame and records it in the gate.
fn draw_now<F: Frontend>(
    frontend: &mut F,
    running: &mut Running,
    mode: DrawMode,
    now: TokioInstant,
) -> Result<(), TuiError> {
    running.sync_derived();
    running.state.spinner_frame = spinner_frame(now, running.epoch);
    frontend.draw(&running.state, mode)?;
    running.redraw.drawn(now);
    Ok(())
}

/// Closes the actor and waits a bounded time for its acknowledgement.
async fn shutdown(sender: &SessionCommandSender) {
    let ack = sender.close();
    let _ = tokio::time::timeout(CLOSE_ACK_TIMEOUT, ack).await;
}

/// Esc during a replay: abandon it, stop the actor, and resume from the
/// current watermark. Loaded nodes stay on screen.
///
/// A failed restart is terminal for the loop: the old actor is already closed,
/// so continuing would leave a dead sender and queue.
async fn restart_session(running: &mut Running) -> Result<(), String> {
    running.projection.cancel_replay();
    running.sync_derived();
    // An explicit restart re-attaches to a page the selection cannot address
    // until the follow-up reload lands (spec 60.13 §3.8, AC-9).
    running.clear_selection_if_any();
    shutdown(&running.sender).await;
    match crate::session::restart(
        &running.factory,
        running.session_id,
        running.state.page.last_seq,
    )
    .await
    {
        Ok((client, events)) => {
            let status = client.watch_status();
            let replay = client.watch_replay();
            let (sender, notices) = spawn_session(
                running.session_id,
                client,
                running.factory.attempt_timeout(),
            );
            running.queue = EventQueue::spawn(events);
            running.sender = sender;
            running.notices = notices;
            running.status = status;
            running.replay = replay;
            // The replaced actor owned the pending `/effort` query.
            running.effort_candidates_rx = None;
            // An unconfirmed submit survives the restart: the resumed attach
            // confirms it, or the epoch check fails it (spec 60.8 §3.9).
            running.reload_in_flight = false;
            running.approval_press = ApprovalPress::default();
            running.state.approval = ApprovalPresentation::default();
            running.state.pending_load_older = false;
            // A restart attaches from `last_seq + 1`; it is not a full replay.
            running.last_window = None;
            // Keep the epoch monotonic: a pending submit stores it, and a
            // restart must still be able to resolve it.
            running.reset_step();
            let connection = running.status.borrow().clone();
            running.reconnect = next_episode(None, &connection, TokioInstant::now());
            running.redraw = RedrawState::default();
            running.state.clear_note_all();
            running.state.replay = None;
            running.state.catching_up = false;
            // The cancelled replay left a partly rebuilt page; one page read
            // repairs it (spec 60.8 §3.7 rule 7).
            if running.page_available {
                running.reload_in_flight = true;
                running.sender.reload_page();
            }
            Ok(())
        }
        Err(error) => Err(format!("restart failed: {error}")),
    }
}

/// Shows a terminal failure and exits the loop on the next return.
fn mark_failed(running: &mut Running, reason: String) {
    running.state.connection = ResumeStatus::Failed { reason };
    // A terminal failure ends the reconnect episode, so no heartbeat remains.
    running.reconnect = None;
    running.redraw.clear_slow_frame();
}

/// The note shown when a switch fails.
///
/// A session created by `/new` already exists on the daemon even when the
/// switch fails, so the note names its short id and points at `/resume`.
fn switch_failure_note(created: bool, session_id: SessionId, reason: &str) -> String {
    if created {
        format!(
            "session {} created but switch failed: {reason}; use /resume to find it",
            crate::short_id(&session_id.to_string())
        )
    } else {
        format!("switch failed: {reason}")
    }
}

/// The current Unix time in milliseconds, for picker age labels.
fn now_ms() -> i64 {
    now_timestamp().as_millis()
}

/// Clears the paging note once the replay finishes or the session attaches.
///
/// The note it is written for is the `first page unavailable` fallback, which
/// describes a page the replay is about to rebuild. It is identified by its
/// text because the paging kind is shared with notes that must survive a status
/// change (`no older messages`, `load more failed`).
fn clear_fallback_note(running: &mut Running) {
    if matches!(running.state.connection, ResumeStatus::Attached)
        || !running.projection.replay_active()
    {
        let is_fallback = running
            .state
            .note
            .as_ref()
            .is_some_and(|note| note.text == FALLBACK_NOTE);
        if is_fallback {
            running.state.clear_note(NoteKind::Paging);
        }
    }
}

/// Whether the page needs the animation deadline.
fn page_animated(view: &TuiState) -> bool {
    crate::composer::runtime_state(view).is_active()
}

/// An empty page carrying the current session identity.
fn empty_like(page: &UiPage) -> UiPage {
    UiPage {
        session_id: page.session_id,
        agent_id: page.agent_id.clone(),
        workspace_id: page.workspace_id.clone(),
        title: String::new(),
        security_profile: None,
        last_seq: 0,
        nodes: Vec::new(),
        facts: rsia_ui_model::UiFacts::default(),
        has_more: false,
        next_before_seq: None,
    }
}

/// Installs a reloaded page without dropping live nodes newer than its
/// snapshot (spec 61.6).
///
/// A page is read at one `seq`; an echo or a tool status applied while the
/// request was in flight has a higher `seq` and is absent from the snapshot.
/// Replacing the page wholesale would erase the user's just-sent prompt or
/// roll a terminal tool status back to `Running`, and the live frame that
/// carried it is already deduped on the resumable stream, so it never comes
/// again.
fn install_reloaded_page(state: &mut TuiState, page: UiPage) {
    let covered = state.page.last_seq;
    let live: Vec<rsia_ui_model::UiNode> = state
        .page
        .nodes
        .iter()
        .filter(|node| node.seq > page.last_seq)
        .cloned()
        .collect();
    state.page = page;
    // Every live frame that advanced the old watermark was applied, so the
    // reload must not move it backwards and re-open a replay window.
    state.page.last_seq = state.page.last_seq.max(covered);
    for node in live {
        match state
            .page
            .nodes
            .iter_mut()
            .find(|existing| existing.id == node.id)
        {
            // A snapshot node with a higher seq is newer than the live copy.
            Some(existing) if existing.seq > node.seq => {}
            Some(existing) => *existing = node,
            None => state.page.nodes.push(node),
        }
    }
    rsia_ui_model::sort_nodes(&mut state.page.nodes);
}

/// A synthetic state used by the startup-error and page-reload tests.
///
/// The failure reason always wins over a lingering `Loading` note: the frame
/// must say what actually went wrong.
#[cfg(test)]
fn error_state(reason: String) -> TuiState {
    let page = UiPage {
        session_id: rsia_protocol::SessionId::new(),
        agent_id: rsia_protocol::AgentId::parse("agent-a").unwrap(),
        workspace_id: rsia_protocol::WorkspaceId::parse("workspace-a").unwrap(),
        title: "startup failed".to_string(),
        security_profile: None,
        last_seq: 0,
        nodes: Vec::new(),
        facts: rsia_ui_model::UiFacts::default(),
        has_more: false,
        next_before_seq: None,
    };
    let mut state = TuiState {
        agent: String::new(),
        workspace: String::new(),
        directory: String::new(),
        branch: None,
        session: SessionRef::from_page(&page),
        notes: Vec::new(),
        picker: SessionPickerState::default(),
        model_picker: ModelPickerState::default(),
        effort_picker: crate::view::EffortPickerState::default(),
        session_effort: crate::session_effort::SessionEffortState::default(),
        session_model: Default::default(),
        page,
        connection: ResumeStatus::Failed {
            reason: reason.clone(),
        },
        draft: String::new(),
        draft_cursor: 0,
        draft_selection: None,
        shell_run: None,
        transcript_scroll: 0,
        detail: DetailLevel::default(),
        spinner_frame: 0,
        panel: PanelState::default(),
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
        mcp_loaded: None,
        replay_active: false,
        replay: None,
        catching_up: false,
        keybindings: rsia_keymap::DEFAULT_BINDINGS.to_vec(),
    };
    state.show_note(NoteKind::Error, reason);
    state
}

/// The placeholder drawn while the session is still starting.
fn startup_state(note: Option<&str>) -> TuiState {
    let page = UiPage {
        session_id: rsia_protocol::SessionId::new(),
        agent_id: rsia_protocol::AgentId::parse("agent-a").unwrap(),
        workspace_id: rsia_protocol::WorkspaceId::parse("workspace-a").unwrap(),
        title: "starting".to_string(),
        security_profile: None,
        last_seq: 0,
        nodes: Vec::new(),
        facts: rsia_ui_model::UiFacts::default(),
        has_more: false,
        next_before_seq: None,
    };
    let mut state = TuiState {
        agent: String::new(),
        workspace: String::new(),
        directory: String::new(),
        branch: None,
        session: SessionRef::from_page(&page),
        notes: Vec::new(),
        picker: SessionPickerState::default(),
        model_picker: ModelPickerState::default(),
        effort_picker: crate::view::EffortPickerState::default(),
        session_effort: crate::session_effort::SessionEffortState::default(),
        session_model: Default::default(),
        page,
        connection: ResumeStatus::Connecting,
        draft: String::new(),
        draft_cursor: 0,
        draft_selection: None,
        shell_run: None,
        transcript_scroll: 0,
        detail: DetailLevel::default(),
        spinner_frame: 0,
        panel: PanelState::default(),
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
        mcp_loaded: None,
        replay_active: false,
        replay: None,
        catching_up: false,
        keybindings: rsia_keymap::DEFAULT_BINDINGS.to_vec(),
    };
    if let Some(note) = note {
        // Both startup lines are about acquiring the first page, and the
        // fallback one survives into the session as a paging note.
        state.show_note(NoteKind::Paging, note);
    }
    state
}

/// Draws one placeholder frame during startup.
fn draw_startup<F: Frontend>(frontend: &mut F, note: Option<&str>) -> Result<(), TuiError> {
    frontend.draw(&startup_state(note), DrawMode::Full)
}

/// The real terminal as a [`Frontend`].
struct TerminalFrontend {
    session: TerminalSession<CrosstermBackend<Stdout>>,
}

impl TerminalFrontend {
    fn enter(keyboard_enhancement: bool) -> Result<Self, TuiError> {
        Ok(Self {
            session: TerminalSession::enter(keyboard_enhancement)?,
        })
    }
}

impl Frontend for TerminalFrontend {
    fn draw(&mut self, state: &TuiState, mode: DrawMode) -> Result<(), TuiError> {
        self.session.draw(state, mode)?;
        Ok(())
    }
}

/// Forwards crossterm events into the loop on a blocking thread.
///
/// The reader also owns a watchdog handle: a Ctrl-C that arrives inside the
/// armed cancel window exits the process directly, without waiting for a
/// potentially wedged UI loop to observe the queued event. The event is still
/// sent so the loop path works for driver-only callers and tests.
fn spawn_terminal_reader(tx: mpsc::Sender<InputEvent>, watchdog: ExitWatchdog) {
    // Detached on purpose: the loop drops the receiver on exit, and the reader
    // then stops on its own within one poll deadline.
    let _reader = spawn_reader(tx, watchdog, read_terminal_event);
}

/// Reads one terminal event, waiting at most [`READER_POLL`].
///
/// `Ok(None)` is a poll timeout, not an error, so the caller can re-check
/// whether the loop still wants input.
fn read_terminal_event() -> Result<Option<crossterm::event::Event>, ()> {
    match crossterm::event::poll(READER_POLL) {
        Ok(true) => crossterm::event::read().map(Some).map_err(|_| ()),
        Ok(false) => Ok(None),
        Err(_) => Err(()),
    }
}

/// Forwards events from `read` into the loop on a blocking thread.
///
/// The reader stops once the loop drops its receiver, so the blocking thread
/// outlives nothing: a reader parked in `crossterm::event::read` kept the
/// runtime's blocking pool alive after `/quit`, and the process only exited
/// when the next keystroke woke it. `read` is a parameter so a test can prove
/// the stop without a terminal.
fn spawn_reader(
    tx: mpsc::Sender<InputEvent>,
    watchdog: ExitWatchdog,
    mut read: impl FnMut() -> Result<Option<crossterm::event::Event>, ()> + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    tokio::task::spawn_blocking(move || {
        while !tx.is_closed() {
            let event = match read() {
                Ok(Some(event)) => event,
                Ok(None) => continue,
                Err(()) => break,
            };
            if let Some(input) = crate::input::translate(event) {
                if let InputEvent::Key(key) = &input
                    && is_ctrl_c(*key)
                    && watchdog.should_force_exit()
                {
                    watchdog.exit_now();
                }
                if tx.blocking_send(input).is_err() {
                    break;
                }
            }
        }
    })
}

/// Formats a reconnect backoff delay for the status bar.
fn human_delay(delay: Duration) -> String {
    if delay.as_millis() < 1_000 {
        format!("{}ms", delay.as_millis())
    } else {
        let seconds = delay.as_secs_f32();
        if (seconds - seconds.round()).abs() < f32::EPSILON {
            format!("{}s", seconds.round() as u64)
        } else {
            format!("{seconds:.1}s")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        NOTICE_BATCH_MAX, clipboard_text, next_episode, notice_needs_redraw, scroll_offset,
        try_drain_notices,
    };
    use crate::copy::{CopyOutcome, note_for};
    use crate::session_command::SessionNotice;
    use rsia_client::ResumeStatus;
    use tokio::sync::mpsc;

    #[test]
    fn queued_notices_drain_and_a_closed_channel_is_reported_once() {
        let (tx, mut rx) = mpsc::channel(4);
        tx.try_send(SessionNotice::Cancelled)
            .expect("queue capacity");
        tx.try_send(SessionNotice::ApprovalSent)
            .expect("queue capacity");
        let mut open = true;

        let drained = try_drain_notices(&mut rx, &mut open);
        assert_eq!(drained.notices.len(), 2);
        assert!(matches!(&drained.notices[0], SessionNotice::Cancelled));
        assert!(matches!(&drained.notices[1], SessionNotice::ApprovalSent));
        assert!(!drained.closed);
        assert!(open);

        drop(tx);
        let drained = try_drain_notices(&mut rx, &mut open);
        assert!(drained.notices.is_empty());
        assert!(drained.closed);
        assert!(!open);

        let drained = try_drain_notices(&mut rx, &mut open);
        assert!(!drained.closed, "the closure is reported once");
        assert!(drained.notices.is_empty());
    }

    #[test]
    fn a_notice_drain_stops_at_the_per_pass_cap() {
        let (tx, mut rx) = mpsc::channel(NOTICE_BATCH_MAX + 1);
        for _ in 0..=NOTICE_BATCH_MAX {
            tx.try_send(SessionNotice::Cancelled)
                .expect("queue capacity");
        }
        let mut open = true;

        let first = try_drain_notices(&mut rx, &mut open);
        assert_eq!(first.notices.len(), NOTICE_BATCH_MAX);
        assert!(!first.closed);

        let second = try_drain_notices(&mut rx, &mut open);
        assert_eq!(second.notices.len(), 1);
    }

    #[test]
    fn only_visible_notices_request_a_frame() {
        assert!(notice_needs_redraw(&SessionNotice::SkillsListed(None)));
        assert!(!notice_needs_redraw(&SessionNotice::ModelsListed(None)));
        assert!(notice_needs_redraw(&SessionNotice::McpCountListed(None)));
        assert!(notice_needs_redraw(&SessionNotice::Cancelled));
    }

    #[test]
    fn scroll_offset_clamps_at_both_edges_and_after_content_shrinks() {
        assert_eq!(scroll_offset(0, -3, Some(28)), 0);
        assert_eq!(scroll_offset(28, 3, Some(28)), 28);
        assert_eq!(scroll_offset(28, -3, Some(28)), 25);
        assert_eq!(scroll_offset(5, 3, Some(28)), 8);
        assert_eq!(scroll_offset(5, 3, None), 8);
        assert_eq!(scroll_offset(usize::MAX, 3, None), usize::MAX);
        assert_eq!(scroll_offset(1_000, -3, Some(20)), 20);
    }

    fn reconnecting() -> ResumeStatus {
        ResumeStatus::Reconnecting {
            attempt: 1,
            next_delay: std::time::Duration::from_secs(1),
        }
    }

    /// `Connecting` between two retries must not restart the clock: the
    /// current client never publishes it, so this is a defensive invariant
    /// (spec 140 AC-2).
    #[test]
    fn reconnect_age_survives_connecting() {
        let start = tokio::time::Instant::now();
        let episode = next_episode(None, &reconnecting(), start).expect("an episode starts");
        let episode = next_episode(
            Some(episode),
            &ResumeStatus::Connecting,
            start + std::time::Duration::from_secs(10),
        );
        let episode = next_episode(
            episode,
            &reconnecting(),
            start + std::time::Duration::from_secs(20),
        )
        .expect("a retry keeps the episode");
        assert!(
            episode.age(start + std::time::Duration::from_secs(25))
                >= std::time::Duration::from_secs(25)
        );
    }

    /// `Attached` ends the episode, so a later reconnect starts a new grid.
    #[test]
    fn an_attached_status_ends_the_episode() {
        let start = tokio::time::Instant::now();
        let episode = next_episode(None, &reconnecting(), start).expect("an episode starts");
        assert!(
            next_episode(Some(episode), &ResumeStatus::Attached, start).is_none(),
            "Attached ends the episode"
        );
    }

    /// The clipboard choke point strips ANSI, OSC 52, and bidi overrides even
    /// when a caller hands it raw text (spec 60.13 AC-16).
    #[test]
    fn clipboard_text_strips_control_sequences() {
        let dirty = "\u{1b}[31mred\u{1b}[0m \u{1b}]52;c;payload\u{7}\u{202e}evil\u{202c}";
        let cleaned = clipboard_text(dirty);
        assert!(!cleaned.contains('\u{1b}'));
        assert!(!cleaned.contains('\u{7}'));
        assert!(!cleaned.contains('\u{202e}'));
        assert!(!cleaned.contains('\u{202c}'));
        assert!(cleaned.contains("red"));
        assert!(cleaned.contains("evil"));
        assert!(!cleaned.contains("payload"));
    }

    /// Text the existing callers already cleaned passes through unchanged, so
    /// the defence-in-depth pass cannot alter a normal copy.
    #[test]
    fn clipboard_text_is_idempotent_on_clean_text() {
        let clean = "hello\nworld";
        assert_eq!(clipboard_text(clean), clean);
        assert_eq!(clipboard_text(&clipboard_text(clean)), clean);
    }

    /// The copy note counts the cleaned text, not the raw input.
    #[test]
    fn note_counts_cleaned_text() {
        let cleaned = clipboard_text("\u{1b}[31mred\u{1b}[0m");
        assert_eq!(cleaned, "red");
        assert_eq!(
            note_for(&CopyOutcome::Confirmed, &cleaned),
            "Copied 1 lines · 3 chars"
        );
    }

    /// Approval arrival drops every interactive layer below it (spec 60.15
    /// §3.6). Playback nodes are not state, so they are not touched here.
    #[test]
    fn closing_lower_layers_drops_every_interactive_layer() {
        use crate::copy::CopyMode;

        let mut state = super::startup_state(None);
        state.show_help();
        state.show_todos();
        state.picker.open = true;
        state.model_picker.open = true;
        state.copy.mode = CopyMode::Keyboard;

        super::close_lower_layers_for_approval(&mut state);

        assert!(!state.panel.open);
        assert!(!state.picker.open);
        assert!(!state.model_picker.open, "the model picker is closed");
        assert!(
            state.completion.suppressed.is_some(),
            "completion is dismissed"
        );
        assert_eq!(state.copy.mode, CopyMode::Off);
        assert!(state.copy.anchor.is_none());
    }

    /// The terminal reader must stop once the loop drops its receiver.
    ///
    /// A reader parked in a blocking read keeps the runtime's blocking pool
    /// alive, so the process lingered after `/quit` until the next keystroke.
    /// The reader polls with a deadline and re-checks the channel, so dropping
    /// the receiver ends it without any input.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_terminal_reader_stops_when_the_loop_drops_its_receiver() {
        use tokio::sync::mpsc;

        let (tx, rx) = mpsc::channel(8);
        let watchdog = crate::terminal::ExitWatchdog::spawn();
        // A reader with no input: every call is a poll timeout.
        let reader = super::spawn_reader(tx, watchdog, || Ok(None));
        drop(rx);
        tokio::time::timeout(std::time::Duration::from_secs(2), reader)
            .await
            .expect("the reader must stop once its receiver is gone")
            .expect("the reader task must not panic");
    }

    /// The composer's active states are the only animation source now.
    #[test]
    fn a_running_tool_state_requests_frames() {
        let mut state = super::startup_state(None);
        state.connection = ResumeStatus::Attached;
        state.page.facts.active_turn = Some(rsia_protocol::TurnId::new());
        state.page.nodes.push(rsia_ui_model::UiNode {
            id: rsia_ui_model::UiNodeId("call:test".into()),
            seq: 1,
            turn_id: None,
            created_at: rsia_protocol::Timestamp::from_millis(0),
            revision: 1,
            kind: rsia_ui_model::UiNodeKind::ToolCall {
                call_id: rsia_protocol::ToolCallId::new(),
                parent_call_id: None,
                tool: "shell.exec".into(),
                args_summary: String::new(),
                status: rsia_ui_model::ToolStatus::Running,
                elapsed_ms: None,
                result_summary: String::new(),
                truncated: false,
                receipt: None,
            },
        });
        assert!(super::page_animated(&state));

        state.page.nodes.clear();
        assert!(super::page_animated(&state), "an active turn is thinking");

        state.page.facts.active_turn = None;
        assert!(!super::page_animated(&state), "an idle view is static");
    }

    fn user_node(seq: u64, text: &str) -> rsia_ui_model::UiNode {
        rsia_ui_model::UiNode {
            id: rsia_ui_model::UiNodeId(format!("message:{seq}")),
            seq,
            turn_id: None,
            created_at: rsia_protocol::Timestamp::from_millis(0),
            revision: 1,
            kind: rsia_ui_model::UiNodeKind::UserMessage {
                text: text.to_string(),
                producer: "rsia-tui".into(),
                attachments: Vec::new(),
            },
        }
    }

    fn tool_node(seq: u64, status: rsia_ui_model::ToolStatus) -> rsia_ui_model::UiNode {
        rsia_ui_model::UiNode {
            id: rsia_ui_model::UiNodeId("call:test".into()),
            seq,
            turn_id: None,
            created_at: rsia_protocol::Timestamp::from_millis(0),
            revision: 1,
            kind: rsia_ui_model::UiNodeKind::ToolCall {
                call_id: rsia_protocol::ToolCallId::new(),
                parent_call_id: None,
                tool: "shell.exec".into(),
                args_summary: String::new(),
                status,
                elapsed_ms: None,
                result_summary: String::new(),
                truncated: false,
                receipt: None,
            },
        }
    }

    /// A page reload must not erase a user echo applied while the page
    /// request was in flight (spec 61.6).
    #[test]
    fn a_reloaded_page_keeps_a_live_user_echo_newer_than_its_snapshot() {
        use rsia_ui_model::ToolStatus;

        let mut state = super::error_state(String::new());
        state.page.last_seq = 6;
        state.page.nodes = vec![user_node(7, "hello"), tool_node(5, ToolStatus::Ok)];

        // The snapshot was read at seq 4: it predates the echo and still sees
        // the tool as running.
        let mut snapshot = state.page.clone();
        snapshot.last_seq = 4;
        snapshot.nodes = vec![tool_node(5, ToolStatus::Running)];

        super::install_reloaded_page(&mut state, snapshot);

        assert_eq!(
            state.page.last_seq, 6,
            "the reload never moves the watermark backwards"
        );
        let texts: Vec<String> = state
            .page
            .nodes
            .iter()
            .filter_map(|node| match &node.kind {
                rsia_ui_model::UiNodeKind::UserMessage { text, .. } => Some(text.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(texts, vec!["hello".to_string()], "the echo survives");
        let status = state.page.nodes.iter().find_map(|node| match &node.kind {
            rsia_ui_model::UiNodeKind::ToolCall { status, .. } => Some(*status),
            _ => None,
        });
        assert_eq!(
            status,
            Some(ToolStatus::Ok),
            "a live terminal status is not rolled back to the snapshot's Running"
        );
    }

    /// A snapshot node that is newer than the live copy stays authoritative.
    #[test]
    fn a_reloaded_page_keeps_a_newer_snapshot_node() {
        use rsia_ui_model::ToolStatus;

        let mut state = super::error_state(String::new());
        state.page.last_seq = 5;
        state.page.nodes = vec![tool_node(5, ToolStatus::Running)];
        let mut snapshot = state.page.clone();
        snapshot.last_seq = 4;
        snapshot.nodes = vec![tool_node(6, ToolStatus::Ok)];

        super::install_reloaded_page(&mut state, snapshot);

        let status = state.page.nodes.iter().find_map(|node| match &node.kind {
            rsia_ui_model::UiNodeKind::ToolCall { status, .. } => Some(*status),
            _ => None,
        });
        assert_eq!(status, Some(ToolStatus::Ok));
    }

    /// The `/effort` candidate fetch is keyed on the argument stage, and the
    /// stage is exactly the cursor-inside-the-token rule the overlay uses.
    ///
    /// The fetch must not fire for the command token itself (zero-argument
    /// `/effort` opens the picker and must not send `config.models`) or for a
    /// second argument, and it must drop the candidates once the cursor leaves
    /// the token (spec 60.20.1 §3.3).
    #[test]
    fn the_effort_stage_is_the_first_argument_under_the_cursor() {
        let mut state = super::startup_state(None);

        state.draft = "/effort".to_string();
        state.draft_cursor = 7;
        assert!(
            !super::in_effort_stage(&state),
            "a bare command token has no argument stage"
        );

        state.draft = "/effort ".to_string();
        state.draft_cursor = 8;
        assert!(
            super::in_effort_stage(&state),
            "the empty first argument is the stage"
        );

        state.draft = "/effort l".to_string();
        state.draft_cursor = 9;
        assert!(super::in_effort_stage(&state), "typing a level stays in it");

        state.draft = "/effort l x".to_string();
        state.draft_cursor = 11;
        assert!(
            !super::in_effort_stage(&state),
            "a second argument is outside the stage"
        );

        state.draft = "/effort l".to_string();
        state.draft_cursor = 3;
        assert!(
            !super::in_effort_stage(&state),
            "a cursor in the command token is outside the stage"
        );

        state.draft = "/effortfoo l".to_string();
        state.draft_cursor = 12;
        assert!(
            !super::in_effort_stage(&state),
            "another command never owns the stage"
        );
    }
}
