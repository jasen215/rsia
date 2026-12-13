//! The local `!cmd` shell escape (spec 147 §4.6).
//!
//! Parsing and display are pure. The daemon owns execution and sends one
//! `shell.user_finished` per run; this module turns that payload into a local
//! card and the composer note. The card anchors to the last transcript node at
//! finish time, so later output renders below it. Nothing here writes the
//! event stream, the UI model, or persistence; `finished` only reads the
//! page's last node id as the card anchor.

use rsia_command::{BangInput, parse_bang};
use rsia_protocol::ErrorCode;
use serde_json::Value;

use crate::state::{NoteKind, ShellRun, TuiState};
use crate::view::LocalCard;

/// What the caller must do after a state transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ShellEffect {
    /// Send `shell.user_cancel` for this run id.
    SendCancel(String),
    /// Put the raw `!cmd` text back into an empty editor.
    RestoreDraft(String),
}

/// The composer text and prompt after the shell prefix is recognised.
pub(crate) struct ShellDisplay<'a> {
    /// The text the editor draws: the command without its `!` prefix.
    pub draft: &'a str,
    /// Cursor offset into `draft`.
    pub cursor: usize,
    /// Selection offsets into `draft`.
    pub selection: Option<(usize, usize)>,
    /// The two-column prompt (`! ` or `> `).
    pub prompt: &'static str,
    /// Placeholder shown when `draft` is empty.
    pub placeholder: Option<&'static str>,
    /// Characters removed from the front of the raw draft.
    pub prefix_chars: usize,
}

impl ShellDisplay<'_> {
    /// Map a display offset back to the raw draft offset.
    pub(crate) fn raw_offset(&self, display_offset: usize) -> usize {
        display_offset.saturating_add(self.prefix_chars)
    }
}

/// Derives what the composer shows for `draft`.
pub(crate) fn display<'a>(
    draft: &'a str,
    cursor: usize,
    selection: Option<(usize, usize)>,
) -> ShellDisplay<'a> {
    match parse_bang(draft) {
        BangInput::Execute(command) => {
            let prefix_chars = draft
                .chars()
                .count()
                .saturating_sub(command.chars().count());
            let cursor = cursor
                .saturating_sub(prefix_chars)
                .min(command.chars().count());
            let selection = selection.map(|(start, end)| {
                (
                    start
                        .saturating_sub(prefix_chars)
                        .min(command.chars().count()),
                    end.saturating_sub(prefix_chars)
                        .min(command.chars().count()),
                )
            });
            ShellDisplay {
                draft: command,
                cursor,
                selection: selection.filter(|(start, end)| start < end),
                prompt: "! ",
                placeholder: None,
                prefix_chars,
            }
        }
        BangInput::Usage => ShellDisplay {
            draft: "",
            cursor: 0,
            selection: None,
            prompt: "! ",
            placeholder: Some("Run shell command"),
            prefix_chars: draft.chars().count(),
        },
        BangInput::Text | BangInput::ContextExcluded => ShellDisplay {
            draft,
            cursor,
            selection,
            prompt: "> ",
            placeholder: None,
            prefix_chars: 0,
        },
    }
}

/// Records the submitted command as the one running run.
///
/// Returns `false` when a run is already in flight; the caller keeps the draft.
pub(crate) fn begin_submit(state: &mut TuiState, command: String, recall: String) -> bool {
    if state.shell_run.is_some() {
        return false;
    }
    state.shell_run = Some(ShellRun {
        run_id: String::new(),
        command,
        recall,
        cancel_sent: false,
    });
    true
}

/// Fills in the run id returned by `shell.user_exec`.
pub(crate) fn started(state: &mut TuiState, run_id: String) {
    if let Some(run) = state.shell_run.as_mut()
        && run.run_id.is_empty()
    {
        run.run_id = run_id;
    }
}

/// Handles a refused `shell.user_exec`.
pub(crate) fn start_failed(
    state: &mut TuiState,
    code: Option<ErrorCode>,
    reason: &str,
) -> Option<ShellEffect> {
    let run = state.shell_run.take()?;
    if code == Some(ErrorCode::Conflict_) {
        state.show_note(NoteKind::Submit, "a shell command is already running");
    } else {
        state.show_note(NoteKind::Submit, format!("shell failed: {reason}"));
    }
    Some(ShellEffect::RestoreDraft(run.recall))
}

/// Renders one finished run as a card and note. Returns whether the view changed.
pub(crate) fn finished(state: &mut TuiState, payload: &Value) -> bool {
    let payload_run = payload
        .get("run_id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let Some(run) = state.shell_run.as_ref() else {
        return false;
    };
    if !run.run_id.is_empty() && run.run_id != payload_run {
        return false;
    }
    let Some(run) = state.shell_run.take() else {
        return false;
    };

    let error = payload.get("error").and_then(Value::as_str);
    let denial = payload.get("denial").and_then(Value::as_str);
    let cancelled = payload
        .get("cancelled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let truncated = payload
        .get("truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let exit_code = payload.get("exit_code").and_then(Value::as_i64);
    let duration_ms = payload
        .get("duration_ms")
        .and_then(Value::as_u64)
        .unwrap_or_default();
    let cwd = payload
        .get("cwd")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let sandbox = payload
        .get("sandbox")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let backend = payload.get("backend").and_then(Value::as_str);
    let isolation = payload.get("isolation").and_then(Value::as_str);
    let group_kill = payload.get("group_kill").and_then(Value::as_str);
    let started = payload.get("started").and_then(Value::as_bool);
    let output = payload
        .get("output_tail")
        .and_then(Value::as_str)
        .unwrap_or_default();

    let mut lines = vec![format!("$ {}", run.command)];
    if !output.is_empty() {
        lines.extend(output.split('\n').map(str::to_string));
    }
    let mut summary = summary(error, denial, cancelled, exit_code, duration_ms, cwd);
    if truncated {
        summary.push_str(" · output truncated");
    }
    if backend == Some("host") {
        summary.push_str(" · host, no isolation");
    }
    if isolation != Some("none") && sandbox == "danger_full_access" {
        summary.push_str(" · unsandboxed");
    }
    if let Some(group_kill) = group_kill.filter(|state| *state != "ok") {
        summary.push_str(" · group kill ");
        summary.push_str(group_kill);
    }
    if started == Some(false) {
        summary.push_str(" · not started");
    }
    lines.push(summary);
    // The card takes its place at the transcript's current watermark, so every
    // node that arrives later renders below it (spec 147 §4.6). A watermark,
    // not the last node id, is what keeps the card in place when the transcript
    // is empty (the common `!cmd` first action) or when a page reload drops the
    // node the card was anchored to.
    let anchor_seq = Some(state.page.last_seq);
    state.notes.push(LocalCard { lines, anchor_seq });

    if let Some((kind, text)) = note(error, denial, cancelled, truncated, exit_code, duration_ms) {
        state.show_note(kind, text);
    }
    true
}

/// Asks to cancel the current run, once.
pub(crate) fn cancel_requested(state: &mut TuiState) -> Option<ShellEffect> {
    let run = state.shell_run.as_mut()?;
    if run.cancel_sent {
        return None;
    }
    if run.run_id.is_empty() {
        state.show_note(NoteKind::Action, "starting the shell command...");
        return None;
    }
    let run_id = run.run_id.clone();
    run.cancel_sent = true;
    Some(ShellEffect::SendCancel(run_id))
}

fn summary(
    error: Option<&str>,
    denial: Option<&str>,
    cancelled: bool,
    exit_code: Option<i64>,
    duration_ms: u64,
    cwd: &str,
) -> String {
    if error == Some("sandbox_unavailable") {
        return "(sandbox unavailable)".to_string();
    }
    if error == Some("timeout") {
        return "(timed out after 120s)".to_string();
    }
    if error == Some("command_blocked") {
        return format!("(blocked) · {}", denial.unwrap_or("blocked by policy"));
    }
    if cancelled {
        return "(cancelled)".to_string();
    }
    if let Some(denial) = denial {
        return format!("(sandbox denied) · {denial}");
    }
    if let Some(error) = error {
        return format!("(failed: {error})");
    }
    match exit_code {
        Some(0) => format!("✓ exit 0 · {duration_ms}ms · cwd {cwd}"),
        Some(code) => format!("✗ exit {code} · {duration_ms}ms · cwd {cwd}"),
        None => "(failed)".to_string(),
    }
}

fn note(
    error: Option<&str>,
    denial: Option<&str>,
    cancelled: bool,
    truncated: bool,
    exit_code: Option<i64>,
    duration_ms: u64,
) -> Option<(NoteKind, String)> {
    if error == Some("sandbox_unavailable") {
        return Some((
            NoteKind::Error,
            "(sandbox unavailable) check the session preset".to_string(),
        ));
    }
    if error == Some("timeout") {
        return Some((NoteKind::Error, "(timed out after 120s)".to_string()));
    }
    if error == Some("command_blocked") {
        return Some((NoteKind::Error, "(blocked)".to_string()));
    }
    if cancelled {
        return Some((NoteKind::Action, "(cancelled)".to_string()));
    }
    if let Some(denial) = denial {
        return Some((NoteKind::Error, format!("(sandbox denied) {denial}")));
    }
    if let Some(error) = error {
        return Some((NoteKind::Error, format!("(failed: {error})")));
    }
    match exit_code {
        Some(0) if truncated => Some((NoteKind::Action, "output truncated".to_string())),
        Some(0) => None,
        Some(code) => Some((NoteKind::Error, format!("✗ exit {code} · {duration_ms}ms"))),
        None => Some((NoteKind::Error, "(failed)".to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{NoteKind, ShellRun, TuiState};
    use serde_json::json;

    fn state() -> TuiState {
        let page = rsia_ui_model::UiPage {
            session_id: rsia_protocol::SessionId::new(),
            agent_id: rsia_protocol::AgentId::parse("agent-a").unwrap(),
            workspace_id: rsia_protocol::WorkspaceId::parse("workspace-a").unwrap(),
            title: "shell".to_string(),
            security_profile: None,
            last_seq: 0,
            nodes: Vec::new(),
            facts: rsia_ui_model::UiFacts::default(),
            has_more: false,
            next_before_seq: None,
        };
        TuiState {
            agent: String::new(),
            workspace: String::new(),
            directory: String::new(),
            branch: None,
            session: crate::state::SessionRef::from_page(&page),
            notes: Vec::new(),
            picker: Default::default(),
            model_picker: Default::default(),
            effort_picker: Default::default(),
            session_model: Default::default(),
            session_effort: Default::default(),
            page,
            connection: rsia_client::ResumeStatus::Attached,
            draft: String::new(),
            draft_cursor: 0,
            draft_selection: None,
            shell_run: None,
            transcript_scroll: 0,
            detail: Default::default(),
            spinner_frame: 0,
            panel: Default::default(),
            expanded_tool: None,
            pending_load_older: false,
            approval: Default::default(),
            note: None,
            pending_submit: false,
            queued_inputs: Vec::new(),
            step_output_tokens: None,
            step_elapsed: None,
            copy: Default::default(),
            completion: Default::default(),
            skills: Vec::new(),
            skills_available: false,
            mcp_loaded: None,
            replay_active: false,
            replay: None,
            catching_up: false,
            keybindings: Vec::new(),
        }
    }

    fn running(run_id: &str) -> TuiState {
        let mut state = state();
        state.shell_run = Some(ShellRun {
            run_id: run_id.to_string(),
            command: "echo hi".to_string(),
            recall: "!echo hi".to_string(),
            cancel_sent: false,
        });
        state
    }

    #[test]
    fn display_strips_the_bang_and_keeps_the_command() {
        let display = display("!git status", 11, None);
        assert_eq!(display.draft, "git status");
        assert_eq!(display.prompt, "! ");
        assert_eq!(display.cursor, 10);
    }

    #[test]
    fn display_shows_the_placeholder_for_a_bare_bang() {
        let display = display("!", 1, None);
        assert_eq!(display.draft, "");
        assert_eq!(display.prompt, "! ");
        assert_eq!(display.placeholder, Some("Run shell command"));
    }

    #[test]
    fn display_leaves_a_non_bang_draft_alone() {
        let display = display("a!b", 3, None);
        assert_eq!(display.draft, "a!b");
        assert_eq!(display.prompt, "> ");
        assert_eq!(display.placeholder, None);
    }

    #[test]
    fn display_maps_a_display_offset_back_to_the_raw_draft() {
        let display = display("!git", 2, None);
        assert_eq!(display.raw_offset(2), 3);
    }

    #[test]
    fn a_finish_before_the_ack_still_renders_a_card() {
        let mut state = running("");
        assert!(finished(
            &mut state,
            &json!({"run_id": "01JCE7Y8Z6QK4M2N8V3T5B9X40", "exit_code": 0, "output_tail": "hi"})
        ));
        assert!(state.shell_run.is_none());
        assert_eq!(state.notes.len(), 1);
        assert_eq!(
            state.notes[0].lines,
            vec!["$ echo hi", "hi", "✓ exit 0 · 0ms · cwd "]
        );
    }

    #[test]
    fn a_finish_for_another_run_is_ignored() {
        let mut state = running("01JCE7Y8Z6QK4M2N8V3T5B9X41");
        assert!(!finished(
            &mut state,
            &json!({"run_id": "01JCE7Y8Z6QK4M2N8V3T5B9X42", "exit_code": 0})
        ));
        assert!(state.shell_run.is_some());
    }

    #[test]
    fn a_nonzero_exit_uses_the_red_summary() {
        let mut state = running("r1");
        finished(
            &mut state,
            &json!({"run_id": "r1", "exit_code": 7, "duration_ms": 5}),
        );
        assert!(state.notes[0].lines.last().unwrap().starts_with("✗ exit 7"));
        assert_eq!(state.note.as_ref().unwrap().kind, NoteKind::Error);
    }

    #[test]
    fn timeout_cancel_denial_and_unavailable_have_their_own_summaries() {
        for (payload, expected) in [
            (
                json!({"run_id": "r1", "error": "timeout", "exit_code": 143}),
                "(timed out after 120s)",
            ),
            (
                json!({"run_id": "r1", "cancelled": true, "exit_code": 130}),
                "(cancelled)",
            ),
            (
                json!({"run_id": "r1", "denial": "outside the workspace", "exit_code": 1}),
                "(sandbox denied) · outside the workspace",
            ),
            (
                json!({"run_id": "r1", "error": "sandbox_unavailable"}),
                "(sandbox unavailable)",
            ),
        ] {
            let mut state = running("r1");
            finished(&mut state, &payload);
            assert_eq!(state.notes[0].lines.last().unwrap(), expected);
        }
    }

    #[test]
    fn truncation_and_unsandboxed_are_appended_to_the_summary() {
        let mut state = running("r1");
        finished(
            &mut state,
            &json!({"run_id": "r1", "exit_code": 0, "truncated": true, "sandbox": "danger_full_access"}),
        );
        let summary = state.notes[0].lines.last().unwrap();
        assert!(summary.ends_with(" · output truncated · unsandboxed"));
    }

    #[test]
    fn a_host_card_says_host_and_no_isolation() {
        let mut state = running("r1");
        finished(
            &mut state,
            &json!({
                "run_id": "r1",
                "exit_code": 0,
                "backend": "host",
                "isolation": "none",
                "group_kill": "ok",
                "started": true
            }),
        );
        let summary = state.notes[0].lines.last().unwrap();
        assert!(summary.ends_with(" · host, no isolation"), "{summary}");
        assert!(!summary.contains("sandbox"), "{summary}");
    }

    #[test]
    fn a_degraded_group_kill_is_shown() {
        let mut state = running("r1");
        finished(
            &mut state,
            &json!({
                "run_id": "r1",
                "exit_code": 0,
                "backend": "host",
                "isolation": "none",
                "group_kill": "degraded",
                "started": true
            }),
        );
        let summary = state.notes[0].lines.last().unwrap();
        assert!(summary.ends_with(" · group kill degraded"), "{summary}");
    }

    #[test]
    fn a_run_that_never_started_is_marked() {
        let mut state = running("r1");
        finished(
            &mut state,
            &json!({"run_id": "r1", "started": false, "error": "spawn_failed"}),
        );
        let summary = state.notes[0].lines.last().unwrap();
        assert!(summary.ends_with(" · not started"), "{summary}");
    }

    #[test]
    fn a_binary_placeholder_is_kept_verbatim() {
        let mut state = running("r1");
        finished(
            &mut state,
            &json!({"run_id": "r1", "exit_code": 0, "output_tail": "[binary output omitted]"}),
        );
        assert_eq!(state.notes[0].lines[1], "[binary output omitted]");
    }

    #[test]
    fn a_conflict_failure_restores_the_recall_text() {
        let mut state = running("");
        let effect = start_failed(&mut state, Some(ErrorCode::Conflict_), "conflict");
        assert_eq!(
            effect,
            Some(ShellEffect::RestoreDraft("!echo hi".to_string()))
        );
        assert!(state.shell_run.is_none());
    }

    #[test]
    fn a_second_cancel_press_does_not_resend() {
        let mut state = running("r1");
        assert_eq!(
            cancel_requested(&mut state),
            Some(ShellEffect::SendCancel("r1".to_string()))
        );
        assert_eq!(cancel_requested(&mut state), None);
    }

    #[test]
    fn cancel_before_the_ack_shows_a_note_and_sends_nothing() {
        let mut state = running("");
        assert_eq!(cancel_requested(&mut state), None);
        assert!(state.note.is_some());
    }

    fn node(id: &str) -> rsia_ui_model::UiNode {
        rsia_ui_model::UiNode {
            id: rsia_ui_model::UiNodeId(id.to_string()),
            seq: 0,
            turn_id: None,
            created_at: rsia_protocol::Timestamp::from_millis(0),
            revision: 1,
            kind: rsia_ui_model::UiNodeKind::Notice {
                level: rsia_ui_model::NoticeLevel::Info,
                text: id.to_string(),
            },
        }
    }

    #[test]
    fn a_finished_run_anchors_its_card_to_the_transcript_watermark() {
        let mut state = running("r1");
        state.page.nodes = vec![node("node:1"), node("node:2")];
        state.page.last_seq = 7;
        assert!(finished(
            &mut state,
            &json!({"run_id": "r1", "exit_code": 0})
        ));
        assert_eq!(state.notes[0].anchor_seq, Some(7));
    }

    #[test]
    fn an_empty_transcript_still_anchors_the_card() {
        // `!cmd` as the first action of a session used to leave the card with no
        // anchor at all, so it stayed against the composer forever.
        let mut state = running("r1");
        assert!(finished(
            &mut state,
            &json!({"run_id": "r1", "exit_code": 0})
        ));
        assert_eq!(state.notes[0].anchor_seq, Some(0));
    }
}
