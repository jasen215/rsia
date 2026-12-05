//! The fixed bottom bar: one identity row with rate, context, and model.
//!
//! `status_rows` reads facts and presentation strings only. The connection
//! glyph never appears here; it belongs to the top bar (spec 61 §3 rule 12).
//! Spec 61.2 replaces the former identity + counter rows with one line.

use ratatui::text::Line;
use rsia_ui_model::{UiFacts, UsageView};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// Builds the single status row for `width`.
///
/// Shape: `directory(branch)` on the left, and
/// `tok/s  cache <pct>%  ctx.xx%/window  model` right-aligned to the last
/// column. Under width pressure the rate drops first, then the cache segment,
/// then the identity degrades before the remaining right group is truncated.
#[must_use]
pub fn status_rows(
    facts: &UiFacts,
    _agent: &str,
    workspace: &str,
    session: &str,
    width: u16,
) -> Vec<Line<'static>> {
    status_rows_with_override(facts, None, _agent, workspace, session, width)
}

/// Builds the single status row with a client-derived session model override.
///
/// When `override_pair` is present its model replaces the `UiFacts.model` id;
/// the effort suffix still comes from the frozen facts (spec 60.19 §3.6).
#[must_use]
pub fn status_rows_with_override(
    facts: &UiFacts,
    override_pair: Option<&(String, String)>,
    _agent: &str,
    workspace: &str,
    session: &str,
    width: u16,
) -> Vec<Line<'static>> {
    status_rows_with_session(
        facts,
        override_pair,
        None,
        None,
        _agent,
        workspace,
        session,
        width,
    )
}

/// Builds the status row with the client-derived model and effort overrides.
///
/// `model_effort` is the overridden model's configured level (when the client
/// knows it); `effort_override` is the session effort. Each one wins over the
/// frozen `UiFacts.model.effort` (spec 60.20 §3.6).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn status_rows_with_session(
    facts: &UiFacts,
    override_pair: Option<&(String, String)>,
    model_effort: Option<&str>,
    effort_override: Option<&str>,
    _agent: &str,
    workspace: &str,
    session: &str,
    width: u16,
) -> Vec<Line<'static>> {
    vec![Line::from(status_row(
        facts,
        override_pair,
        model_effort,
        effort_override,
        workspace,
        session,
        width,
    ))]
}

fn status_row(
    facts: &UiFacts,
    override_pair: Option<&(String, String)>,
    model_effort: Option<&str>,
    effort_override: Option<&str>,
    workspace: &str,
    session: &str,
    width: u16,
) -> String {
    let identity = identity_segment(workspace, session);
    let context = facts.usage.as_ref().and_then(|usage| {
        let window = usage.context_window?;
        if window == 0 {
            return None;
        }
        let percent = match usage.context_tokens {
            Some(tokens) => format!("{:.2}%", (tokens as f64 * 100.0 / window as f64).min(100.0)),
            None => "--".to_string(),
        };
        Some(format!("{percent}/{}", window_label(Some(window))))
    });
    let effort = effort_override
        .or(model_effort)
        .or_else(|| {
            facts
                .model
                .as_ref()
                .and_then(|model| model.effort.as_deref())
        })
        .filter(|effort| !effort.is_empty());
    let model = override_pair.map_or_else(
        || {
            facts.model.as_ref().and_then(|model| {
                if model.id.is_empty() {
                    return None;
                }
                Some(match effort {
                    Some(effort) => format!("{}[{effort}]", model.id),
                    None => model.id.clone(),
                })
            })
        },
        |(_, model)| {
            Some(match effort {
                Some(effort) => format!("{model}[{effort}]"),
                None => model.clone(),
            })
        },
    );
    let cache = facts
        .usage
        .as_ref()
        .and_then(|usage| usage.cache.as_ref())
        .and_then(|cache| cache.turn.as_ref())
        .and_then(rsia_ui_model::CacheCountsView::hit_percent)
        .map(|percent| format!("cache {percent}%"));
    // The right group is `tok/s  cache  ctx/window  model`, right-aligned to
    // the editor surface's last column so the model ends flush with the input
    // box (spec 60.11).
    const RIGHT_PAD: usize = 0;
    let width = usize::from(width);
    let rate = facts.usage.as_ref().and_then(step_rate);
    let context = context.unwrap_or_default();
    let model = model.unwrap_or_default();
    let mut right = right_group(rate.as_deref(), cache.as_deref(), &context, &model);
    if right.width() + RIGHT_PAD >= width && rate.is_some() {
        right = right_group(None, cache.as_deref(), &context, &model);
    }
    if right.width() + RIGHT_PAD >= width && cache.is_some() {
        right = right_group(None, None, &context, &model);
    }
    let right_width = right.width();
    if right_width + RIGHT_PAD >= width {
        let visible = truncate_width(&right, width.saturating_sub(RIGHT_PAD));
        return format!("{visible}{}", " ".repeat(RIGHT_PAD));
    }
    let left_budget = width - right_width - RIGHT_PAD - 1;
    let identity = truncate_width(&identity, left_budget);
    let gap = width - identity.width() - right_width - RIGHT_PAD;
    format!(
        "{identity}{}{right}{}",
        " ".repeat(gap),
        " ".repeat(RIGHT_PAD)
    )
}

/// `tok/s` of the most recent model call, or `None` when the step is incomplete.
fn step_rate(usage: &UsageView) -> Option<String> {
    let tokens = usage.step_output_tokens?;
    let wall_ms = usage.step_wall_time_ms?;
    if tokens == 0 || wall_ms == 0 {
        return None;
    }
    // Round to the displayed precision first so 99.96 renders as `100 tok/s`
    // instead of `100.0 tok/s`, which would contradict the >= 100 integer rule.
    let rate = (tokens as f64 * 1000.0 / wall_ms as f64 * 10.0).round() / 10.0;
    if rate >= 100.0 {
        Some(format!("{} tok/s", rate.round() as u64))
    } else {
        Some(format!("{:.1} tok/s", rate))
    }
}

/// Joins the non-empty right-group segments with exactly two spaces.
fn right_group(rate: Option<&str>, cache: Option<&str>, context: &str, model: &str) -> String {
    let mut parts: Vec<&str> = Vec::with_capacity(4);
    if let Some(rate) = rate {
        parts.push(rate);
    }
    if let Some(cache) = cache {
        parts.push(cache);
    }
    if !context.is_empty() {
        parts.push(context);
    }
    if !model.is_empty() {
        parts.push(model);
    }
    parts.join("  ")
}

/// Takes the prefix of `text` that fits in `max` display columns.
fn fit_width(text: &str, max: usize) -> String {
    let mut out = String::new();
    let mut used = 0;
    for ch in text.chars() {
        let char_width = ch.width().unwrap_or(0);
        if used + char_width > max {
            break;
        }
        out.push(ch);
        used += char_width;
    }
    out
}

/// Truncates to `width` display columns, appending `…` when anything dropped.
fn truncate_width(text: &str, width: usize) -> String {
    if text.width() <= width {
        return text.to_string();
    }
    if width == 0 {
        return String::new();
    }
    let mut truncated = fit_width(text, width - 1);
    truncated.push('…');
    truncated
}

/// `workspace(session)` with control characters cleaned; empty parts become `-`.
fn identity_segment(workspace: &str, session: &str) -> String {
    let workspace = segment(workspace);
    let session = segment(session);
    if session == "-" || session == workspace {
        workspace
    } else {
        format!("{workspace}({session})")
    }
}

/// Cleans one segment. An empty or whitespace-only segment is `-`.
fn segment(value: &str) -> String {
    let cleaned = value
        .chars()
        .map(|character| match character {
            '|' => '/',
            control if control.is_control() => ' ',
            other => other,
        })
        .collect::<String>();
    if cleaned.trim().is_empty() {
        "-".to_string()
    } else {
        cleaned
    }
}

/// `1M`, `200k`, or the raw count for a context window.
fn window_label(window: Option<u64>) -> String {
    let Some(window) = window else {
        return "?".to_string();
    };
    if window >= 1_000_000 {
        format!("{}M", window / 1_000_000)
    } else if window >= 1_000 {
        format!("{}K", window / 1_000)
    } else {
        window.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_ui_model::UiModel;

    fn facts_with_model(id: &str, effort: Option<&str>) -> UiFacts {
        UiFacts {
            model: Some(UiModel {
                provider: "test".into(),
                id: id.into(),
                effort: effort.map(str::to_string),
            }),
            active_turn: None,
            todo: None,
            usage: None,
            pending_interaction: None,
            route: None,
        }
    }

    #[test]
    fn the_effort_override_replaces_the_frozen_suffix() {
        let facts = facts_with_model("m1", Some("low"));
        let line =
            status_rows_with_session(&facts, None, None, Some("high"), "agent", "ws", "s", 120)[0]
                .to_string();
        assert!(line.contains("m1[high]"), "{line}");
    }

    #[test]
    fn the_model_override_effort_wins_when_no_session_effort_exists() {
        let facts = facts_with_model("m1", Some("low"));
        let pair = ("p".to_string(), "m2".to_string());
        let line = status_rows_with_session(
            &facts,
            Some(&pair),
            Some("medium"),
            None,
            "agent",
            "ws",
            "s",
            120,
        )[0]
        .to_string();
        assert!(line.contains("m2[medium]"), "{line}");
    }
}
