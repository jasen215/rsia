//! The render input: one coherent view of the interactive session.
//!
//! [`TuiState`] is the complete input to rendering. It carries the transport
//! status owned by `rsia-client`, the draft input, navigation depth, transient
//! overlays, and display identity. Nothing here is derived from terminal
//! dimensions; [`UiMode`] says whether there is a terminal at all.

use rsia_client::ResumeStatus;
use rsia_keymap::Binding;
use rsia_protocol::{
    AgentId, MessageId, SessionId, WorkspaceId, WorkspaceTrust, WorkspaceWriteAuthorizationView,
};
use rsia_ui_model::{UiNodeId, UiPage};
use std::time::Duration;
use tokio::time::Instant;

use crate::approval::ApprovalPresentation;
use crate::copy::CopyState;
use crate::view::{
    LocalCard, ModelPickerState, PanelContent, PanelKind, PanelState, SessionPickerState,
};

/// The typed identity of the session this view follows.
///
/// Command execution and the session switch read these ids; `agent` and
/// `workspace` stay the status-bar display strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRef {
    pub session_id: SessionId,
    pub agent_id: AgentId,
    pub workspace_id: WorkspaceId,
    /// The security profile the page carried, forwarded to `/new`.
    pub security_profile: Option<String>,
}

impl SessionRef {
    /// Builds the identity from a page. The page is the authority for the ids.
    #[must_use]
    pub fn from_page(page: &UiPage) -> Self {
        Self {
            session_id: page.session_id,
            agent_id: page.agent_id.clone(),
            workspace_id: page.workspace_id.clone(),
            security_profile: page.security_profile.clone(),
        }
    }
}

/// The slash-command completion overlay's own state (spec 61.5).
///
/// It is terminal-only client state: it never enters `UiFacts`, the wire, or
/// disk. `selected` and `window_start` are written by the input layer and read
/// with clamping by the renderer, so a list that shrinks can never panic.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompletionState {
    /// The command token whose overlay the user dismissed; `None` means no
    /// dismissal. Matching is by value, so a different token reopens it.
    pub suppressed: Option<String>,
    /// The highlighted match. Read clamped to `0..matches.len()`.
    pub selected: usize,
    /// The first match in the visible window; paging and resize maintain it.
    pub window_start: usize,
    /// The `/effort` argument candidates, fetched once when the parameter
    /// stage opened and dropped when it closes (spec 60.20.1 §3.3).
    ///
    /// This is the one stored value here. It holds no session or model
    /// identity: leaving the stage drops it, so the next entry refetches
    /// instead of serving a stale catalogue.
    pub effort: Option<EffortCandidates>,
}

/// The levels the `/effort` argument overlay offers, in the picker's order.
///
/// Built by the same helper the effort picker uses, so the two layers can never
/// disagree about the effective model's allowed levels or the current one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EffortCandidates {
    /// The levels to offer, in the catalogue's declared order.
    pub levels: Vec<String>,
    /// The level the session currently runs, when it is in `levels`.
    pub current: Option<String>,
}

/// What a transient note is for (spec 61.8 §3.2).
///
/// The kind gives the note its default lifetime and nothing else: no kind
/// blocks a write, so the last writer always wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoteKind {
    Info,
    Paging,
    Submit,
    Action,
    Error,
}

impl NoteKind {
    /// The default lifetime for this kind (spec 61.8 §3.2).
    const fn ttl(self) -> Duration {
        match self {
            Self::Action => Duration::from_secs(3),
            Self::Info | Self::Paging | Self::Submit | Self::Error => Duration::from_secs(10),
        }
    }
}

/// One transient composer note with the instant it expires (spec 61.8 §3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusNote {
    pub kind: NoteKind,
    pub text: String,
    /// Always set: every stored note expires.
    pub expires_at: Instant,
}

/// One accepted-but-not-yet-echoed input the daemon queued (spec 145 §3.7).
///
/// The daemon owns the queue; this is only the client's memory of what it
/// still owes the user: the message id whose echo removes the row, the depth
/// the receipt reported, and the exact draft text to restore if the session
/// loses the queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedSubmit {
    pub message_id: MessageId,
    pub depth: u32,
    pub recall: String,
}

/// One running user shell escape (`!cmd`), owned by the local client only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellRun {
    /// Empty until `shell.user_exec` returns its run id.
    pub run_id: String,
    pub command: String,
    /// The raw `!cmd` text, restored when the daemon refuses the run.
    pub recall: String,
    /// Whether Esc already sent `shell.user_cancel`, so a second press does not.
    pub cancel_sent: bool,
}

/// One coherent view of the interactive session.
///
/// `connection` is the client's own [`ResumeStatus`], not a TUI mirror: the
/// event loop forwards status updates without translating them, so the title
/// bar can never disagree with the transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuiState {
    pub agent: String,
    pub workspace: String,
    /// The workspace directory name shown in the status bar.
    pub directory: String,
    /// The git branch read from `.git/HEAD`, when available.
    pub branch: Option<String>,
    pub page: UiPage,
    pub session: SessionRef,
    /// Client-local cards, rendered after their anchor node, or at the
    /// transcript tail when unanchored.
    pub notes: Vec<LocalCard>,
    pub picker: SessionPickerState,
    /// The `/model` picker; terminal-only, never persisted.
    pub model_picker: ModelPickerState,
    /// The `/effort` picker; terminal-only, never persisted.
    pub effort_picker: crate::view::EffortPickerState,
    /// The session model override this client derived from the event stream
    /// (spec 60.19). Terminal-only and never persisted.
    pub session_model: crate::session_model::SessionModelState,
    /// The session effort override this client derived from the event stream
    /// (spec 60.20). Terminal-only and never persisted.
    pub session_effort: crate::session_effort::SessionEffortState,
    pub connection: ResumeStatus,
    pub draft: String,
    /// The draft cursor as a character offset into `draft`, in
    /// `0..=draft.chars().count()`. The interactive loop keeps it in sync with
    /// the editor; rendering clamps it (spec 60.3).
    pub draft_cursor: usize,
    /// The composer selection as `(start, end)` character offsets, normalized;
    /// `None` when nothing is selected. The interactive loop mirrors it from
    /// the editor (spec 60.14).
    pub draft_selection: Option<(usize, usize)>,
    /// The local `!cmd` run, if one is in flight. Never persisted.
    pub shell_run: Option<ShellRun>,
    /// Transcript rows scrolled up from the newest output; `0` follows the
    /// bottom. Mouse wheel and `transcript.scroll_bottom` own it (spec 60.6).
    pub transcript_scroll: usize,
    pub detail: DetailLevel,
    /// The spinner phase reserved for the 61.4 composer status line.
    ///
    /// p60 advances it from the wall clock at the animation deadline; only
    /// `spinner_frame(now, epoch)` is injectable, and a redraw never increments
    /// it (spec 60.0 §8.2 rule 8). Tool rows are static since 61.3 and do not
    /// read it.
    pub spinner_frame: usize,
    pub panel: PanelState,
    pub expanded_tool: Option<UiNodeId>,
    pub pending_load_older: bool,
    /// What the approval renderer needs. Derived from the loop; never
    /// authoritative (spec 60.16 §3.1).
    pub approval: ApprovalPresentation,
    /// The transient composer note. The loop replaces it; it is never queued.
    pub note: Option<StatusNote>,
    /// Whether a submitted turn is still waiting for its echo or receipt.
    pub pending_submit: bool,
    /// Inputs the daemon accepted while a turn was running, oldest first.
    ///
    /// This is the only store: the composer marker and the close-restore
    /// fallback both read it, so the two can never disagree (spec 145 §3.7).
    pub queued_inputs: Vec<QueuedSubmit>,
    /// Output tokens of the current step; `None` is unknown.
    pub step_output_tokens: Option<u64>,
    /// Elapsed time of the current or just-finished step; `None` is unknown.
    pub step_elapsed: Option<Duration>,
    /// The active copy selection, driven by mouse and keyboard input (spec 60.13).
    pub copy: CopyState,
    /// The slash-command completion overlay; terminal-only, never persisted.
    pub completion: CompletionState,
    /// The names from the last bound-session `skills.list`; never bodies or
    /// paths.
    pub skills: Vec<String>,
    /// Whether the daemon answered `skills.list` successfully.
    pub skills_available: bool,
    /// The loaded MCP server count (`state == ready`) from `security.status`;
    /// `None` is unknown or the interface is permanently unavailable.
    pub mcp_loaded: Option<usize>,
    /// A loop-refreshed mirror of `Projection::replay_active`.
    ///
    /// The renderer has no projection, and 61.5 hides the completion overlay
    /// during a replay. The mirror is derived, never authoritative; the only
    /// writers are `Running::sync_derived` and `HeadlessDriver::apply`.
    pub replay_active: bool,
    /// Loop-refreshed mirror of the replay window: `(applied, through)`.
    pub replay: Option<(u64, u64)>,
    /// Loop-refreshed mirror of the event queue's depth flag.
    pub catching_up: bool,
    /// The effective keybinding table loaded once at startup.
    ///
    /// A session switch keeps it, and dispatch resolves through it, so keys
    /// and help always describe the same table.
    pub keybindings: Vec<Binding>,
}

impl TuiState {
    /// Stores `text` when it is not all whitespace; the last write wins.
    ///
    /// Returns whether the slot was written.
    pub fn show_note(&mut self, kind: NoteKind, text: impl Into<String>) -> bool {
        self.show_note_for(kind, text, kind.ttl())
    }

    /// Stores `text` with an explicit lifetime instead of the kind's default.
    pub fn show_note_for(
        &mut self,
        kind: NoteKind,
        text: impl Into<String>,
        ttl: Duration,
    ) -> bool {
        let text = text.into();
        if text.trim().is_empty() {
            return false;
        }
        self.note = Some(StatusNote {
            kind,
            text,
            expires_at: Instant::now() + ttl,
        });
        true
    }

    /// Clears the note only while it still belongs to `kind`.
    pub fn clear_note(&mut self, kind: NoteKind) -> bool {
        if self.note.as_ref().is_some_and(|note| note.kind == kind) {
            self.note = None;
            return true;
        }
        false
    }

    /// Clears any note.
    pub fn clear_note_all(&mut self) -> bool {
        self.note.take().is_some()
    }

    /// Clears the note once `now` has reached its deadline.
    pub fn expire_note(&mut self, now: Instant) -> bool {
        if self
            .note
            .as_ref()
            .is_some_and(|note| note.expires_at <= now)
        {
            self.note = None;
            return true;
        }
        false
    }

    /// The next deadline the loop must wake for, if a note is present.
    #[must_use]
    pub fn note_deadline(&self) -> Option<Instant> {
        self.note.as_ref().map(|note| note.expires_at)
    }

    /// Whether the composer status row has anything to draw.
    ///
    /// Three of these are not stored notes: replay progress and the catch-up
    /// marker are derived render inputs, and a session that is not attached
    /// always names its state on this row since the connection note is gone
    /// (spec 61.8 §3.1, §3.4).
    #[must_use]
    pub fn shows_composer_status(&self) -> bool {
        !self.page.nodes.is_empty()
            || !self.draft.is_empty()
            || self.note.is_some()
            || self.replay.is_some()
            || self.catching_up
            || !self.queued_inputs.is_empty()
            || self.shell_run.is_some()
            || !matches!(self.connection, ResumeStatus::Attached)
    }

    /// The depth the most recent queued submission reported.
    #[must_use]
    pub fn queued_depth(&self) -> Option<u32> {
        self.queued_inputs.last().map(|queued| queued.depth)
    }

    /// Whether an approval, the session picker, the model picker, or a panel
    /// owns input.
    ///
    /// These layers sit above every non-modal surface, so the completion
    /// overlay and the mouse layer both consult this one predicate.
    #[must_use]
    pub fn modal_open(&self) -> bool {
        self.page.facts.pending_interaction.is_some()
            || self.picker.open
            || self.model_picker.open
            || self.panel.open
    }

    /// Opens the unified panel with `content` when the content area is tall
    /// enough (spec 60.18).
    ///
    /// Opening a panel closes the session picker and turns copy mode off, so
    /// only one surface owns the keys. Returns whether the panel opened.
    pub fn open_panel(&mut self, content: PanelContent) -> bool {
        if !crate::view::panel::can_open() {
            return false;
        }
        self.picker.close();
        self.copy.mode = crate::copy::CopyMode::Off;
        self.copy.clear();
        self.panel.open(content);
        self.note = None;
        true
    }

    /// Opens the unified Help panel, returning whether it opened.
    ///
    /// The body is the generated key table, one blank row, then the generated
    /// command table (spec 60.18). A terminal too short for a panel leaves the
    /// view unchanged.
    pub fn show_help(&mut self) -> bool {
        let lines = crate::view::help::help_panel_lines(&self.keybindings);
        self.open_panel(PanelContent::info(PanelKind::Help, "help", lines))
    }

    /// Closes Help when it is already the open panel, otherwise opens it.
    ///
    /// Any other info panel is replaced by Help. Returns whether the toggle
    /// changed the view: closing always does, opening reports whether the
    /// panel could open.
    pub fn toggle_help(&mut self) -> bool {
        self.toggle_panel(PanelKind::Help, Self::show_help)
    }

    /// Opens the unified todos panel, returning whether it opened.
    ///
    /// The body is derived from `UiFacts.todo` on every frame, so the stored
    /// lines stay empty. A terminal too short for a panel leaves the view
    /// unchanged.
    pub fn show_todos(&mut self) -> bool {
        self.open_panel(PanelContent::info(PanelKind::Todos, "todos", Vec::new()))
    }

    /// Opens the workspace trust picker for `workspace`, returning whether it
    /// opened.
    ///
    /// The picker only chooses; accepting the choice is the caller's job. A
    /// terminal too short for a panel leaves the view unchanged.
    pub fn show_trust_prompt(&mut self, workspace: &str, current: WorkspaceTrust) -> bool {
        self.open_panel(PanelContent::trust(workspace, current))
    }

    /// Opens the workspace write authorization picker for `workspace`, returning
    /// whether it opened.
    ///
    /// The picker only chooses; accepting the choice is the caller's job. A
    /// terminal too short for a panel leaves the view unchanged.
    pub fn show_write_auth_prompt(
        &mut self,
        workspace: &str,
        status: &WorkspaceWriteAuthorizationView,
    ) -> bool {
        let notes =
            crate::view::panel::WRITE_AUTH_DISCLAIMERS.len() + usize::from(status.reason.is_some());
        if !crate::view::panel::can_open_with_notes(notes) {
            return false;
        }
        self.open_panel(PanelContent::write_auth(workspace, status))
    }

    /// Closes the todos panel when it is already open, otherwise opens it.
    ///
    /// Any other info panel is replaced by the todos panel. Returns whether the
    /// toggle changed the view: closing always does, opening reports whether
    /// the panel could open.
    pub fn toggle_todos(&mut self) -> bool {
        self.toggle_panel(PanelKind::Todos, Self::show_todos)
    }

    /// Closes `kind` when it is the open panel, otherwise opens it.
    fn toggle_panel(&mut self, kind: PanelKind, open: fn(&mut Self) -> bool) -> bool {
        if self.panel.open && self.panel.kind == kind {
            self.panel.close();
            return true;
        }
        open(self)
    }
}

/// The p60.0 name for the render input.
///
/// p60.0 shipped a local `ConnectionState` and called the state `TuiView`;
/// p60.1 promotes the type but keeps the alias so the render tests need no
/// rename.
pub type TuiView = TuiState;

/// Where the view renders: a real terminal size, or an explicit headless one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiMode {
    /// Full-screen interactive mode; dimensions come from the terminal.
    Terminal,
    /// Frame-producing mode with caller-supplied dimensions.
    Headless { width: u16, height: u16 },
}

/// How much detail each transcript node shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DetailLevel {
    #[default]
    Overview,
    Details,
    All,
}
