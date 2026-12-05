//! Panel content and one-shot card builders shared by the slash commands.
//!
//! The unified info panels take plain line vectors from
//! [`status_panel_lines`] and [`config_panel_lines`].
//! The remaining cards are the one-shot surfaces that stay in the transcript
//! (errors and permission results), plus the read-only `/model` catalogue that
//! 60.17 moves into a picker panel. Everything here is built from state the TUI
//! already holds and never reaches the page or the event stream (spec 60.1
//! §3.7, spec 60.18).

use rsia_client::{ClientError, ResumeStatus};
use rsia_protocol::ConfigStatusView;
use rsia_ui_model::{CacheCountsView, TodoView, UsageView, current_todo, todo_counts};

use crate::composer::format_tokens;
use crate::state::TuiState;
use crate::view::LocalCard;

/// The label column width shared by every status row.
const LABEL: usize = 10;

/// The read-only `/status` panel: one row per field, `-` for anything absent.
///
/// Every value comes from the applied `UiFacts`, `ResumeStatus`, and
/// `SessionRef`; the panel is a snapshot and is never updated in place.
#[must_use]
pub fn status_panel_lines(state: &TuiState) -> Vec<String> {
    let facts = &state.page.facts;
    let model = match &facts.model {
        Some(model) => format!(
            "{}/{}  effort {}",
            model.provider,
            model.id,
            model.effort.as_deref().unwrap_or("default")
        ),
        None => "-  effort default".to_string(),
    };
    let context = context_field(facts.usage.as_ref());
    let cost = facts
        .usage
        .as_ref()
        .and_then(|usage| usage.cost_micros)
        .map_or_else(|| "-".to_string(), cost_text);
    let turn = if facts.active_turn.is_some() {
        "active"
    } else {
        "idle"
    };
    let session = format!("{}  seq {}", state.session.session_id, state.page.last_seq);

    vec![
        row("agent", &state.session.agent_id.to_string()),
        row("workspace", &state.session.workspace_id.to_string()),
        row("session", &session),
        row("model", &model),
        row("context", &context),
        row("cache", &cache_field(facts.usage.as_ref())),
        row("cost", &cost),
        row("turn", turn),
        row("connection", connection_word(&state.connection)),
        row("todo", &todo_field(facts.todo.as_ref())),
    ]
}

/// The `/config` panel: the saved/applied publication and its restart surface.
#[must_use]
pub fn config_panel_lines(view: &ConfigStatusView) -> Vec<String> {
    let sync = if view.saved == view.applied {
        " (in sync)"
    } else {
        " (out of sync)"
    };
    let restart = if view.restart_required { "yes" } else { "no" };
    let cold = list_or_dash(&view.cold_paths);
    let overridden = list_or_dash(&view.overridden_paths);
    let error = view.error.as_deref().unwrap_or("none");
    vec![
        config_row("generation", &view.generation),
        config_row("saved", &view.saved),
        config_row("applied", &format!("{}{sync}", view.applied)),
        config_row("restart", restart),
        config_row("cold", &cold),
        config_row("overridden", &overridden),
        config_row("error", error),
        "read-only; use rsia config apply".to_string(),
    ]
}

/// A one-line card naming the command and the error it received.
#[must_use]
pub fn error_card(label: &str, error: &ClientError) -> LocalCard {
    error_card_text(label, &error.to_string())
}

/// A one-line card for a failure already rendered as text.
#[must_use]
pub(crate) fn error_card_text(label: &str, reason: &str) -> LocalCard {
    LocalCard {
        lines: vec![format!("{label}: {reason}")],
        anchor_seq: None,
    }
}

/// One `  label   value` config row, with the value aligned at column 12.
fn config_row(label: &str, value: &str) -> String {
    format!("  {label:<LABEL$}  {value}")
}

/// `a, b`, or `-` when the list is empty.
fn list_or_dash(items: &[String]) -> String {
    if items.is_empty() {
        "-".to_string()
    } else {
        items.join(", ")
    }
}

/// Formats one `label   value` row.
fn row(label: &str, value: &str) -> String {
    format!("{label:<LABEL$} {value}")
}

/// The transport word the status panel prints.
///
/// `Connecting` has no word in the spec; the transport is not usable yet, so
/// it shares `reconnecting` until the first attach succeeds.
fn connection_word(status: &ResumeStatus) -> &'static str {
    match status {
        ResumeStatus::Attached => "attached",
        ResumeStatus::Reconnecting { .. } | ResumeStatus::Connecting => "reconnecting",
        ResumeStatus::Closed => "closed",
        ResumeStatus::Failed { .. } => "failed",
    }
}

/// `tokens/window (percent%)`, with `-` for absent values and an absent window.
fn context_field(usage: Option<&UsageView>) -> String {
    let Some(usage) = usage else {
        return "-/- (-)".to_string();
    };
    let tokens = usage.context_tokens;
    let window = usage.context_window.filter(|window| *window > 0);
    let tokens_text = tokens.map_or_else(|| "-".to_string(), |value| value.to_string());
    let window_text = window.map_or_else(|| "-".to_string(), |value| value.to_string());
    let percent = match (tokens, window) {
        (Some(tokens), Some(window)) => {
            let percent = tokens.saturating_mul(100).saturating_add(window / 2) / window;
            format!("{percent}%")
        }
        _ => "-".to_string(),
    };
    format!("{tokens_text}/{window_text} ({percent})")
}

/// `$1.23`, two decimals, from micro-dollars.
fn cost_text(micros: u64) -> String {
    format!("${:.2}", micros as f64 / 1_000_000.0)
}

/// `session ... · last ...`, each scope present, or `-` when neither is.
fn cache_field(usage: Option<&UsageView>) -> String {
    let Some(cache) = usage.and_then(|usage| usage.cache.as_ref()) else {
        return "-".to_string();
    };
    let mut parts = Vec::new();
    if let Some(session) = cache.session.as_ref() {
        parts.push(cache_scope("session", session));
    }
    if let Some(turn) = cache.turn.as_ref() {
        parts.push(cache_scope("last", turn));
    }
    if parts.is_empty() {
        "-".to_string()
    } else {
        parts.join(" · ")
    }
}

/// `label percent (read/prompt, w write)`, omitting an unknown or zero write.
fn cache_scope(label: &str, counts: &CacheCountsView) -> String {
    let percent = counts
        .hit_percent()
        .map_or_else(|| "-".to_string(), |value| format!("{value}%"));
    let write = counts
        .write_tokens
        .filter(|tokens| *tokens > 0)
        .map(|tokens| format!(", w {}", format_tokens(tokens)))
        .unwrap_or_default();
    format!(
        "{label} {percent} ({}/{}{write})",
        format_tokens(counts.read_tokens),
        format_tokens(counts.prompt_tokens)
    )
}

/// `done/total  current value`, excluding cancelled items from `total`.
fn todo_field(todo: Option<&TodoView>) -> String {
    let Some(todo) = todo else {
        return "-/-  current none".to_string();
    };
    let counts = todo_counts(todo);
    let current = current_todo(todo).map_or("none", |item| item.content.as_str());
    format!("{}/{}  current {current}", counts.completed, counts.total)
}
