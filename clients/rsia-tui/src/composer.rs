//! The composer status line above the editor (spec 61.4).
//!
//! One pure derivation from [`TuiState`] decides what the line says about the
//! running process; the renderer turns that plus the right-aligned detail
//! level into exactly one row. It reads the view only: no clock, no cached
//! state, and no write back into [`TuiState`].

use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use rsia_client::ResumeStatus;
use rsia_ui_model::{ToolStatus, UiBlock, UiNode, UiNodeKind, UiPage};
use std::time::Duration;
use unicode_width::UnicodeWidthStr;

use crate::state::{DetailLevel, StatusNote, TuiState};
use crate::theme::{hint_style, theme};
use crate::view::tool::bash_status;
use crate::view::{clean_single_line, truncate_display};

/// The ten spinner phases (spec 61.4 §4.2 rule 4).
const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

/// The separator between two left pieces.
const SEPARATOR: &str = " · ";

/// The runtime state of the composer line, in precedence order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RuntimeState {
    Connecting,
    Reconnecting {
        attempt: u32,
        next_delay_secs: u64,
    },
    Disconnected {
        reason: String,
    },
    WaitingForApproval {
        title: String,
    },
    Sending,
    RunningTool {
        tool: String,
        detail: Option<String>,
    },
    UserShell {
        command: String,
    },
    Thinking,
    Streaming,
    Idle,
}

impl RuntimeState {
    /// Whether the model is working, so the step clock should run.
    pub(crate) fn is_active(&self) -> bool {
        matches!(
            self,
            Self::Sending
                | Self::RunningTool { .. }
                | Self::UserShell { .. }
                | Self::Thinking
                | Self::Streaming
        )
    }
}

/// One segment of the left half, before width degradation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Piece {
    Status,
    Note,
    Elapsed,
    Detail,
    Tokens,
    Queued,
}

/// The current step's output-token display.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TokenSuffix {
    pub value: u64,
    pub estimated: bool,
}

struct LeftPiece {
    piece: Piece,
    text: String,
    style: Style,
}

/// Derives the runtime state from the current session view.
#[must_use]
pub(crate) fn runtime_state(view: &TuiState) -> RuntimeState {
    match &view.connection {
        ResumeStatus::Connecting => return RuntimeState::Connecting,
        ResumeStatus::Reconnecting {
            attempt,
            next_delay,
        } => {
            return RuntimeState::Reconnecting {
                attempt: *attempt,
                next_delay_secs: next_delay.as_secs() + u64::from(next_delay.subsec_nanos() > 0),
            };
        }
        ResumeStatus::Failed { reason } => {
            return RuntimeState::Disconnected {
                reason: reason.clone(),
            };
        }
        ResumeStatus::Closed => {
            return RuntimeState::Disconnected {
                reason: "closed".to_string(),
            };
        }
        ResumeStatus::Attached => {}
    }

    if let Some(interaction) = view.page.facts.pending_interaction.as_ref() {
        return RuntimeState::WaitingForApproval {
            title: interaction.title.clone(),
        };
    }
    if view.pending_submit {
        return RuntimeState::Sending;
    }
    if view.page.facts.active_turn.is_some() {
        if let Some((tool, detail)) = running_tool(view) {
            return RuntimeState::RunningTool { tool, detail };
        }
        if streaming_assistant(&view.page) {
            return RuntimeState::Streaming;
        }
        return RuntimeState::Thinking;
    }
    if let Some(run) = view.shell_run.as_ref() {
        return RuntimeState::UserShell {
            command: single_line(&run.command),
        };
    }
    RuntimeState::Idle
}

/// The highest-`seq` streaming assistant message's character estimate.
///
/// `ceil(ascii / 1.5) + non_ascii`: one non-ASCII character counts as one
/// token, and two ASCII characters count as roughly three tokens (spec 61.4
/// §4.2 rule 6).
#[must_use]
pub(crate) fn estimate_output_tokens(page: &UiPage) -> u64 {
    let Some(blocks) = page
        .nodes
        .iter()
        .filter_map(|node| match &node.kind {
            UiNodeKind::AssistantMessage {
                blocks, streaming, ..
            } if *streaming => Some((node.seq, blocks)),
            _ => None,
        })
        .max_by_key(|(seq, _)| *seq)
        .map(|(_, blocks)| blocks)
    else {
        return 0;
    };

    let mut ascii = 0_u64;
    let mut non_ascii = 0_u64;
    for block in blocks {
        if let UiBlock::Text(text) = block {
            for character in text.chars() {
                if character.is_ascii() {
                    ascii = ascii.saturating_add(1);
                } else {
                    non_ascii = non_ascii.saturating_add(1);
                }
            }
        }
    }
    ascii
        .saturating_mul(2)
        .div_ceil(3)
        .saturating_add(non_ascii)
}

/// The live stream estimate while streaming, else the current step's settled
/// tokens; `None` when the step is unknown or still zero.
#[must_use]
pub(crate) fn step_token_suffix(view: &TuiState) -> Option<TokenSuffix> {
    let settled = view.step_output_tokens?;
    let estimate = estimate_output_tokens(&view.page);
    if estimate > 0 {
        Some(TokenSuffix {
            value: estimate,
            estimated: true,
        })
    } else if settled > 0 {
        Some(TokenSuffix {
            value: settled,
            estimated: false,
        })
    } else {
        None
    }
}

/// The current step's elapsed time, only for the four active states.
#[must_use]
pub(crate) fn step_time(runtime: &RuntimeState, elapsed: Option<Duration>) -> Option<Duration> {
    elapsed.filter(|_| runtime.is_active())
}

/// Formats one step's elapsed time.
#[must_use]
fn format_elapsed(elapsed: Duration) -> String {
    let millis = elapsed.as_millis();
    // Round to the displayed precision first, so 59.96s becomes `1m 00s`
    // rather than the out-of-range `60.0s`.
    let tenths = millis.saturating_add(50) / 100;
    if tenths < 600 {
        return format!("{}.{}s", tenths / 10, tenths % 10);
    }
    let secs = tenths / 10;
    if secs < 3_600 {
        return format!("{}m {:02}s", secs / 60, secs % 60);
    }
    format!("{}h {:02}m", secs / 3_600, (secs % 3_600) / 60)
}

/// Abbreviates a token count with an uppercase `K` or `M`.
fn format_tokens(value: u64) -> String {
    if value < 1_000 {
        return value.to_string();
    }
    if value < 10_000 {
        return one_decimal(value, 100, "K");
    }
    if value < 1_000_000 {
        let thousands = (value + 500) / 1_000;
        return if thousands >= 1_000 {
            "1M".to_string()
        } else {
            format!("{thousands}K")
        };
    }
    one_decimal(value, 100_000, "M")
}

/// Rounds `value / (divisor * 10)` half up and drops a zero fraction.
fn one_decimal(value: u64, divisor: u64, suffix: &str) -> String {
    let tenths = (value + divisor / 2) / divisor;
    let whole = tenths / 10;
    let fraction = tenths % 10;
    if fraction == 0 {
        format!("{whole}{suffix}")
    } else {
        format!("{whole}.{fraction}{suffix}")
    }
}

/// The highest-`seq` running tool, with its display name and optional detail.
fn running_tool(view: &TuiState) -> Option<(String, Option<String>)> {
    let active_turn = view.page.facts.active_turn.as_ref();
    let node = view
        .page
        .nodes
        .iter()
        .filter(|node| running_node(node, active_turn))
        .max_by_key(|node| node.seq)?;
    match &node.kind {
        UiNodeKind::ToolCall {
            tool, args_summary, ..
        } => Some((
            rsia_ui_model::tool::display_name(tool).to_string(),
            first_line(args_summary),
        )),
        UiNodeKind::BashExecution { command, .. } => {
            Some(("bash".to_string(), first_line(command)))
        }
        _ => None,
    }
}

/// Whether `node` is a tool the composer shows as running.
fn running_node(node: &UiNode, active_turn: Option<&rsia_protocol::TurnId>) -> bool {
    match &node.kind {
        UiNodeKind::ToolCall { status, .. } => matches!(
            status,
            ToolStatus::Queued | ToolStatus::Preparing | ToolStatus::Running
        ),
        UiNodeKind::BashExecution {
            exit_code,
            cancelled,
            ..
        } => {
            bash_status(*exit_code, *cancelled, node.turn_id.as_ref(), active_turn)
                == ToolStatus::Running
        }
        _ => false,
    }
}

/// Whether the newest assistant message is still streaming.
fn streaming_assistant(page: &rsia_ui_model::UiPage) -> bool {
    page.nodes
        .iter()
        .filter_map(|node| match &node.kind {
            UiNodeKind::AssistantMessage { streaming, .. } => Some((node.seq, *streaming)),
            _ => None,
        })
        .max_by_key(|(seq, _)| *seq)
        .is_some_and(|(_, streaming)| streaming)
}

/// Cleans and flattens one dynamic string to a single line.
fn single_line(text: &str) -> String {
    clean_single_line(text).trim().to_string()
}

/// The first cleaned line of `text`, or `None` when it is empty.
fn first_line(text: &str) -> Option<String> {
    let line = single_line(text.lines().next().unwrap_or(""));
    (!line.is_empty()).then_some(line)
}

/// The detail value's style (spec 61.4 §4.4).
fn detail_style(detail: DetailLevel) -> Style {
    match detail {
        DetailLevel::Overview => hint_style(),
        DetailLevel::Details => Style::default(),
        DetailLevel::All => Style::default().add_modifier(Modifier::BOLD),
    }
}

/// The detail value's plain spelling.
const fn detail_name(detail: DetailLevel) -> &'static str {
    match detail {
        DetailLevel::Overview => "overview",
        DetailLevel::Details => "details",
        DetailLevel::All => "all",
    }
}

/// The right-aligned `detail: <level>` group.
///
/// The key that changes the level is named once, in the hint row, so this
/// group stays flush against the right edge at every width.
fn right_group(detail: DetailLevel) -> (Vec<Span<'static>>, usize) {
    let dim = hint_style();
    let name = detail_name(detail);
    let spans = vec![
        Span::styled("detail: ", dim),
        Span::styled(name, detail_style(detail)),
    ];
    let total = spans.iter().map(|span| span.content.width()).sum::<usize>();
    (spans, total)
}

/// The left half's status piece, before width degradation.
fn status_piece(runtime: &RuntimeState, spinner_frame: usize) -> LeftPiece {
    let dim = hint_style();
    let palette = theme();
    let spinner = SPINNER[spinner_frame % SPINNER.len()];
    let (text, style) = match runtime {
        RuntimeState::Connecting => ("◌ connecting…".to_string(), dim),
        RuntimeState::Reconnecting {
            attempt,
            next_delay_secs,
        } => (
            format!("◌ reconnecting in {next_delay_secs}s · attempt {attempt}"),
            Style::default().fg(palette.warning),
        ),
        RuntimeState::Disconnected { reason } => (
            format!("○ disconnected · {}", single_line(reason)),
            Style::default().fg(palette.error),
        ),
        RuntimeState::WaitingForApproval { title } => (
            format!("⏸ awaiting approval · {}", single_line(title)),
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        ),
        RuntimeState::Sending => (format!("{spinner} sending…"), Style::default()),
        RuntimeState::RunningTool { tool, .. } => (format!("{spinner} {tool} running"), dim),
        RuntimeState::UserShell { command } => {
            (format!("{spinner} shell: {command}"), Style::default())
        }
        RuntimeState::Thinking => (format!("{spinner} thinking…"), dim),
        RuntimeState::Streaming => (format!("{spinner} streaming…"), dim),
        RuntimeState::Idle => (String::new(), Style::default()),
    };
    LeftPiece {
        piece: Piece::Status,
        text,
        style,
    }
}

/// The display columns of one styled left piece.
fn piece_width(piece: &LeftPiece) -> usize {
    piece.text.width()
}

/// The display columns of the joined left pieces.
fn left_width(pieces: &[LeftPiece]) -> usize {
    if pieces.is_empty() {
        return 0;
    }
    pieces.iter().map(piece_width).sum::<usize>() + (pieces.len() - 1) * SEPARATOR.width()
}

/// The three derived facts behind the note segment, in priority order.
///
/// They are one segment's inputs, not three independent ones, so they travel
/// together: a caller cannot pass them in the wrong order.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct NoteInput<'a> {
    /// An explicit note written by the loop.
    pub note: Option<&'a StatusNote>,
    /// How far the full replay got, as `(applied, through)`.
    pub replay: Option<(u64, u64)>,
    /// Whether the local queue is deeper than its threshold.
    pub catching_up: bool,
    /// The depth the daemon reported for the newest queued input.
    pub queued: Option<u32>,
}

impl<'a> NoteInput<'a> {
    /// Reads the derived fields of `view`.
    pub(crate) fn of(view: &'a TuiState) -> Self {
        Self {
            note: view.note.as_ref(),
            replay: view.replay,
            catching_up: view.catching_up,
            queued: view.queued_depth(),
        }
    }
}

/// The transient note segment: the explicit note, else replay progress, else
/// the catch-up marker.
fn note_piece(input: NoteInput<'_>) -> Option<LeftPiece> {
    let text = input
        .note
        .map(|note| single_line(&note.text))
        .filter(|text| !text.is_empty())
        .or_else(|| {
            input
                .replay
                .map(|(applied, through)| format!("replaying {applied}/{through}"))
        })
        .or_else(|| input.catching_up.then(|| "catching up".to_string()))?;
    Some(LeftPiece {
        piece: Piece::Note,
        text,
        style: hint_style(),
    })
}

/// Builds the composer row.
#[must_use]
pub(crate) fn composer_status_line(
    runtime: RuntimeState,
    spinner_frame: usize,
    elapsed: Option<Duration>,
    tokens: Option<TokenSuffix>,
    note: NoteInput<'_>,
    detail: DetailLevel,
    width: u16,
) -> Line<'static> {
    if width == 0 {
        return Line::default();
    }
    if width == 1 {
        return Line::from("…");
    }

    let (right, right_width) = right_group(detail);
    if right_width > usize::from(width) {
        let plain = right
            .iter()
            .map(|span| span.content.as_ref())
            .collect::<String>();
        return Line::from(truncate_display(&plain, width));
    }

    let budget = usize::from(width).saturating_sub(right_width + 1);
    if width < crate::layout::MIN_WIDTH || budget < 8 {
        return right_only(&right, right_width, width);
    }

    let status = status_piece(&runtime, spinner_frame);
    let mut pieces = vec![status];
    // The order is fixed: what is running, what it is doing, how long it has
    // run, how much it produced, and finally the transient note.
    if let RuntimeState::RunningTool {
        detail: Some(tool_detail),
        ..
    } = &runtime
    {
        let style = pieces[0].style;
        pieces.push(LeftPiece {
            piece: Piece::Detail,
            text: tool_detail.clone(),
            style,
        });
    }
    if let Some(elapsed) = elapsed {
        pieces.push(LeftPiece {
            piece: Piece::Elapsed,
            text: format_elapsed(elapsed),
            style: hint_style(),
        });
    }
    if let Some(tokens) = tokens {
        pieces.push(LeftPiece {
            piece: Piece::Tokens,
            text: format!(
                "↓ {}{} tokens",
                if tokens.estimated { "~" } else { "" },
                format_tokens(tokens.value)
            ),
            style: hint_style(),
        });
    }
    if let Some(depth) = note.queued {
        pieces.push(LeftPiece {
            piece: Piece::Queued,
            text: format!("⏳ queued {depth}"),
            style: hint_style(),
        });
    }
    if let Some(note) = note_piece(note) {
        pieces.push(note);
    }
    pieces.retain(|piece| !piece.text.is_empty());

    // L1: drop the tool detail first.
    if left_width(&pieces) > budget {
        pieces.retain(|piece| piece.piece != Piece::Detail);
    }
    // L2: drop the elapsed segment.
    if left_width(&pieces) > budget {
        pieces.retain(|piece| piece.piece != Piece::Elapsed);
    }
    // L3: drop the token suffix.
    if left_width(&pieces) > budget {
        pieces.retain(|piece| piece.piece != Piece::Tokens);
    }
    // L3b: drop the queued marker. It is informational; the note below is
    // actionable, so the marker yields to it.
    if left_width(&pieces) > budget {
        pieces.retain(|piece| piece.piece != Piece::Queued);
    }
    // L4: truncate the transient note to what remains. A note is actionable,
    // so keep its prefix rather than dropping it outright.
    if left_width(&pieces) > budget {
        let note_width = pieces
            .iter()
            .find(|piece| piece.piece == Piece::Note)
            .map(piece_width);
        if let Some(note_width) = note_width {
            let others = left_width(&pieces).saturating_sub(note_width + SEPARATOR.width());
            // The separator is only paid for when something runs before the
            // note; a note alone in the left half gets the whole budget.
            let separator = if pieces.len() == 1 {
                0
            } else {
                SEPARATOR.width()
            };
            let allowed = budget.saturating_sub(others + separator);
            if allowed >= 4 {
                let limit = u16::try_from(allowed).unwrap_or(u16::MAX);
                for piece in &mut pieces {
                    if piece.piece == Piece::Note {
                        piece.text = truncate_display(&piece.text, limit);
                    }
                }
            } else {
                pieces.retain(|piece| piece.piece != Piece::Note);
            }
        }
    }
    // L5: truncate the remaining status text.
    if left_width(&pieces) > budget {
        let limit = u16::try_from(budget).unwrap_or(u16::MAX);
        for piece in &mut pieces {
            piece.text = truncate_display(&piece.text, limit);
        }
    }

    let left = left_width(&pieces);
    let gap = usize::from(width).saturating_sub(left + right_width);
    let mut spans: Vec<Span<'static>> = Vec::with_capacity(pieces.len() * 2 + 2);
    for (index, piece) in pieces.into_iter().enumerate() {
        if index > 0 {
            spans.push(Span::styled(SEPARATOR, hint_style()));
        }
        spans.push(Span::styled(piece.text, piece.style));
    }
    spans.push(Span::raw(" ".repeat(gap)));
    spans.extend(right);
    Line::from(spans)
}

/// The right group alone, right-aligned to `width`.
fn right_only(right: &[Span<'static>], right_width: usize, width: u16) -> Line<'static> {
    let pad = usize::from(width).saturating_sub(right_width);
    let mut spans = Vec::with_capacity(right.len() + 1);
    if pad > 0 {
        spans.push(Span::raw(" ".repeat(pad)));
    }
    spans.extend(right.iter().cloned());
    Line::from(spans)
}

#[cfg(test)]
mod tests {
    use super::{
        NoteInput, RuntimeState, composer_status_line, format_elapsed, format_tokens, runtime_state,
    };
    use crate::headless::HeadlessDriver;
    use crate::{DetailLevel, ResumeStatus, TuiState};
    use rsia_protocol::{AgentId, SessionId, WorkspaceId};
    use rsia_ui_model::{InteractionOption, InteractionView, UiFacts, UiPage};
    use std::time::Duration;

    fn state(facts: UiFacts) -> TuiState {
        let page = UiPage {
            session_id: SessionId::new(),
            agent_id: AgentId::parse("agent-a").unwrap(),
            workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
            title: "composer".to_string(),
            last_seq: 0,
            nodes: Vec::new(),
            facts,
            has_more: false,
            next_before_seq: None,
        };
        let mut state = HeadlessDriver::new(page).state;
        state.connection = ResumeStatus::Attached;
        state
    }

    fn approval_view() -> TuiState {
        state(UiFacts {
            pending_interaction: Some(InteractionView {
                id: "i".to_string(),
                title: "Approve bash".to_string(),
                detail: String::new(),
                options: vec![InteractionOption {
                    id: "allow_once".to_string(),
                    label: "allow once".to_string(),
                    tone: None,
                }],
                can_remember: None,
                can_remember_session: None,
                suggestions: Vec::new(),
                display: None,
            }),
            ..UiFacts::default()
        })
    }

    fn line(state: &TuiState, frame: usize) -> String {
        composer_status_line(
            runtime_state(state),
            frame,
            None,
            None,
            NoteInput::of(state),
            DetailLevel::Overview,
            80,
        )
        .to_string()
    }

    /// A note that never expires during the test, for signature-fitting.
    fn note(text: &str) -> crate::StatusNote {
        crate::StatusNote {
            kind: crate::NoteKind::Info,
            text: text.to_string(),
            expires_at: tokio::time::Instant::now() + Duration::from_secs(60),
        }
    }

    #[test]
    fn zero_width_is_empty_and_one_column_is_an_ellipsis() {
        let zero = composer_status_line(
            RuntimeState::Idle,
            0,
            None,
            None,
            NoteInput::default(),
            DetailLevel::Overview,
            0,
        );
        assert!(zero.spans.is_empty());
        let one = composer_status_line(
            RuntimeState::Idle,
            0,
            None,
            None,
            NoteInput::default(),
            DetailLevel::Overview,
            1,
        );
        assert_eq!(one.to_string(), "…");
    }

    #[test]
    fn approval_is_exact_and_does_not_follow_the_spinner_frame() {
        let mut state = approval_view();
        state.pending_submit = true;
        let first = line(&state, 0);
        assert!(
            first.starts_with("⏸ awaiting approval · Approve bash"),
            "{first:?}"
        );
        assert_eq!(line(&state, 5), first);
    }

    #[test]
    fn approval_outranks_sending_and_tool_states() {
        assert!(line(&approval_view(), 0).starts_with("⏸ awaiting approval"));
    }

    #[test]
    fn replay_progress_and_catch_up_fill_the_note_segment() {
        let replaying = composer_status_line(
            RuntimeState::Idle,
            0,
            None,
            None,
            NoteInput {
                note: None,
                replay: Some((3, 9)),
                catching_up: true,
                queued: None,
            },
            DetailLevel::Overview,
            80,
        )
        .to_string();
        assert!(replaying.contains("replaying 3/9"), "{replaying:?}");
        assert!(!replaying.contains("catching up"), "{replaying:?}");

        let catching = composer_status_line(
            RuntimeState::Idle,
            0,
            None,
            None,
            NoteInput {
                note: None,
                replay: None,
                catching_up: true,
                queued: None,
            },
            DetailLevel::Overview,
            80,
        )
        .to_string();
        assert!(catching.contains("catching up"), "{catching:?}");
    }

    #[test]
    fn the_note_outranks_replay_progress_and_catch_up() {
        let line = composer_status_line(
            RuntimeState::Thinking,
            0,
            None,
            None,
            NoteInput {
                note: Some(&note("Interrupting...")),
                replay: Some((1, 9)),
                catching_up: true,
                queued: None,
            },
            DetailLevel::Overview,
            80,
        )
        .to_string();
        assert!(line.contains("Interrupting..."), "{line:?}");
        assert!(!line.contains("replaying"), "{line:?}");
        assert!(!line.contains("catching up"), "{line:?}");
    }

    #[test]
    fn a_long_actionable_note_keeps_its_prefix() {
        let text = "cancel the current turn first (Esc or Ctrl+C)";
        let line = composer_status_line(
            RuntimeState::Thinking,
            0,
            None,
            None,
            NoteInput {
                note: Some(&note(text)),
                ..NoteInput::default()
            },
            DetailLevel::Overview,
            80,
        )
        .to_string();
        assert!(line.contains("cancel the current turn first"), "{line:?}");
    }

    #[test]
    fn token_abbreviation_boundaries_round_half_up() {
        assert_eq!(format_tokens(999), "999");
        assert_eq!(format_tokens(1_234), "1.2K");
        assert_eq!(format_tokens(1_999), "2K");
        assert_eq!(format_tokens(12_345), "12K");
        assert_eq!(format_tokens(1_234_567), "1.2M");
    }

    #[test]
    fn a_detail_wider_than_the_line_is_truncated() {
        let line = composer_status_line(
            RuntimeState::Idle,
            0,
            None,
            None,
            NoteInput::default(),
            DetailLevel::Overview,
            10,
        );
        assert_eq!(line.to_string(), "detail: o…");
    }

    #[test]
    fn elapsed_format_boundaries() {
        assert_eq!(format_elapsed(Duration::from_millis(0)), "0.0s");
        assert_eq!(format_elapsed(Duration::from_millis(12_300)), "12.3s");
        assert_eq!(format_elapsed(Duration::from_millis(59_940)), "59.9s");
        assert_eq!(format_elapsed(Duration::from_millis(59_960)), "1m 00s");
        assert_eq!(format_elapsed(Duration::from_secs(63)), "1m 03s");
        assert_eq!(format_elapsed(Duration::from_secs(3_780)), "1h 03m");
    }
}
