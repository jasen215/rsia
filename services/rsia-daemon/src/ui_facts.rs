//! The live session facts `session.ui_page` carries beside the transcript
//! nodes (spec 60.0 §4.3).
//!
//! Every fact here mirrors an existing projection: the todo list is p57's
//! [`project_todos`] output verbatim, usage is p59's [`SessionUsage`], and a
//! pending approval is the broker's read-only view. Nothing is recomputed and
//! no version is compared on the daemon side.

use rsia_core::config::{PublicationSnapshot, effective_reasoning};
use rsia_core::context::model_limits::classify_endpoint;
use rsia_core::permissions::{PathAccess, PermissionMatcher, PermissionScope};
use rsia_core::todo::{TodoStatus, project_todos};
use rsia_core::tools::policy::{ApprovalSuggestion, PendingApprovalView};
use rsia_core::turn::SessionUsage;
use rsia_protocol::ui_page::{
    CacheCountsWire, CacheUsageWire, InteractionOptionWire, InteractionToneWire,
    InteractionViewWire, RouteStatusWire, TodoItemViewWire, TodoStatusWire, TodoViewWire,
    UiFactsWire, UiModelWire, UsageViewWire,
};
use rsia_protocol::{
    Event, ROUTE_DECISION_KIND, RouteDecisionPayload, SessionEvent, TurnId, TurnUsage,
};
use rsia_ui_model::CacheCountsView;

use crate::model_display::display_limits;

/// Build the facts half of `session.ui_page` from live session state.
///
/// `todo` is always `Some` because the handler only calls this after
/// `get_session` succeeded; an empty log projects the empty list. `usage` is
/// always `Some`; `output_tokens` is a real cumulative value, so zero is
/// reported, while `cost_micros`, `context_tokens`, and `context_window` are
/// `None` when unknown. Only the first pending approval is shown in v1.
#[must_use]
pub fn build_facts(
    events: &[Event],
    usage: &SessionUsage,
    model: Option<UiModelWire>,
    context_window: Option<u64>,
    active_turn: Option<TurnId>,
    pending: &[PendingApprovalView],
) -> UiFactsWire {
    let todos = project_todos(events);
    let mut context_tokens = None;
    let mut model_input_limit = None;
    for event in events {
        if let SessionEvent::ContextBuilt {
            tokens_estimated,
            model_input_limit: limit,
            ..
        } = &event.event
        {
            if context_tokens.is_none_or(|(seq, _)| event.seq >= seq) {
                context_tokens = Some((event.seq, *tokens_estimated));
            }
            if let Some(limit) = limit
                && model_input_limit.is_none_or(|(seq, _)| event.seq >= seq)
            {
                model_input_limit = Some((event.seq, *limit));
            }
        }
    }

    let session = session_cache(usage);
    let turn = events
        .iter()
        .rev()
        .find_map(|event| match &event.event {
            SessionEvent::TurnEnd { usage, .. } => Some(usage.as_ref().and_then(turn_cache)),
            _ => None,
        })
        .flatten();
    let cache = (session.is_some() || turn.is_some()).then_some(CacheUsageWire { session, turn });

    UiFactsWire {
        model,
        active_turn,
        todo: Some(TodoViewWire {
            version: todos.version,
            items: todos.items.into_iter().map(todo_item_view).collect(),
            fingerprint: todos.fingerprint,
        }),
        usage: Some(UsageViewWire {
            context_tokens: context_tokens.map(|(_, tokens)| tokens),
            // The resolved model input limit is the real denominator; the
            // configured window is only the fallback (spec 32.1 §3.10).
            context_window: model_input_limit.map(|(_, limit)| limit).or(context_window),
            output_tokens: Some(usage.budget.tokens_out),
            cached_tokens: usage.cache_read_tokens,
            // v1 has no cost producer, so a stored zero means "not priced".
            cost_micros: (usage.budget.cost_micros != 0).then_some(usage.budget.cost_micros),
            cache,
        }),
        pending_interaction: pending.first().map(interaction_view),
        route: route_status(events),
    }
}

/// The session-scoped cache counters, or `None` when the fold is unknown.
///
/// An empty session has no prompt to weigh, and an estimate anywhere in the
/// fold means the total is not a real observation. Both cases stay absent
/// rather than becoming a zero ratio (spec 2026-12-04 p207 §3.4).
fn session_cache(usage: &SessionUsage) -> Option<CacheCountsWire> {
    if usage.completed_turns == 0 || usage.estimated_turns != 0 {
        return None;
    }
    CacheCountsView::new(
        usage.cache_read_tokens,
        usage.cache_write_tokens,
        usage.budget.tokens_in,
    )
    .map(Into::into)
}

/// The latest turn's cache counters, or `None` when that turn is estimated.
fn turn_cache(usage: &TurnUsage) -> Option<CacheCountsWire> {
    if usage.estimated {
        return None;
    }
    CacheCountsView::new(
        usage.cache_read_tokens,
        usage.cache_write_tokens,
        usage.budget.tokens_in,
    )
    .map(Into::into)
}

/// The last routed turn's status, or `None` when no turn froze a route.
///
/// The decision is written once per routed turn, after the loop stops
/// switching, so the newest one is the session's current route. An empty
/// order cannot name a preference and reports no status.
fn route_status(events: &[Event]) -> Option<RouteStatusWire> {
    let decision = events.iter().rev().find_map(|event| match &event.event {
        SessionEvent::Custom { kind, payload, .. } if kind == ROUTE_DECISION_KIND => {
            serde_json::from_value::<RouteDecisionPayload>(payload.clone()).ok()
        }
        _ => None,
    })?;
    let preferred = decision.order.first()?.clone();
    let committed = decision
        .committed
        .and_then(|index| decision.order.get(index))
        .cloned();
    let degraded = committed.as_ref() != Some(&preferred);
    Some(RouteStatusWire {
        preferred,
        committed,
        degraded,
    })
}

/// Map the deployment's selected model pair onto the fact view.
///
/// The second value is the context window shown for the selected [`ModelSpec`]:
/// its configured window, or the static family default when unset (spec 225
/// §3.5). Both values are `None` when the deployment has no model pair or the
/// pair is absent from the provider table.
///
/// [`ModelSpec`]: rsia_core::config::ModelSpec
#[must_use]
pub fn model_view_from_snapshot(
    snapshot: &PublicationSnapshot,
) -> (Option<UiModelWire>, Option<u64>) {
    let Some(selected) = snapshot.deployment.model.as_ref() else {
        return (None, None);
    };
    let Some(provider) = snapshot
        .deployment
        .providers
        .iter()
        .find(|provider| provider.provider_id == selected.default_provider)
    else {
        return (None, None);
    };
    let Some(spec) = provider
        .models
        .iter()
        .find(|model| model.model == selected.default_model)
    else {
        return (None, None);
    };

    let window = display_limits(spec, classify_endpoint(&provider.base_url)).context_window;

    (
        Some(UiModelWire {
            provider: selected.default_provider.clone(),
            id: selected.default_model.clone(),
            effort: effective_reasoning(spec)
                .map(|effective| effective.effort.as_str().to_string()),
        }),
        Some(u64::from(window)),
    )
}

fn todo_item_view(item: rsia_core::todo::TodoItem) -> TodoItemViewWire {
    TodoItemViewWire {
        content: item.content,
        status: match item.status {
            TodoStatus::Pending => TodoStatusWire::Pending,
            TodoStatus::InProgress => TodoStatusWire::InProgress,
            TodoStatus::Completed => TodoStatusWire::Completed,
            TodoStatus::Cancelled => TodoStatusWire::Cancelled,
        },
    }
}

fn interaction_view(pending: &PendingApprovalView) -> InteractionViewWire {
    let mut options = vec![option("allow_once", "Allow once", None)];
    let label = pending
        .suggestions
        .first()
        .map(|suggestion| suggestion.summary.as_str())
        .unwrap_or("Always allow");
    if pending.can_remember {
        options.push(option("always_allow", label, None));
    }
    if pending.can_remember_session {
        // A batched card names the count so the choice is not read as a
        // single-path rule (spec 305 §8.8); a card with no suggestion says
        // what the choice remembers instead of copying the "Always allow"
        // fallback (spec 302 §2.1 item 8).
        let session_label = match pending.suggestions.len() {
            0 => "Allow for this session".to_owned(),
            1 => label.to_owned(),
            count => format!("Allow {count} paths for this session"),
        };
        options.push(option("allow_session", &session_label, None));
    }
    options.push(option("deny", "Deny", Some(InteractionToneWire::Danger)));
    InteractionViewWire {
        id: pending.approval_id.to_string(),
        title: pending
            .tool_id
            .as_ref()
            .map(|id| id.as_str().to_string())
            .or_else(|| pending.display.as_ref().map(|display| display.line()))
            .unwrap_or_else(|| "approval".to_owned()),
        detail: pending
            .display
            .as_ref()
            .and_then(|display| display.private_network_warning())
            .map_or_else(
                || pending.summary.clone(),
                |warning| format!("{}\n{warning}", pending.summary),
            ),
        options,
        can_remember: Some(pending.can_remember),
        can_remember_session: Some(pending.can_remember_session),
        suggestions: pending.suggestions.iter().map(suggestion_view).collect(),
        display: pending.display.clone(),
    }
}

fn suggestion_view(suggestion: &ApprovalSuggestion) -> rsia_protocol::ApprovalSuggestionView {
    rsia_protocol::ApprovalSuggestionView {
        scope: match suggestion.scope {
            PermissionScope::Project => rsia_protocol::PermissionScope::Project,
            PermissionScope::User => rsia_protocol::PermissionScope::User,
        },
        matcher: match &suggestion.matcher {
            PermissionMatcher::Tool { tool_id } => rsia_protocol::PermissionMatcherView::Tool {
                tool_id: tool_id.as_str().to_owned(),
            },
            PermissionMatcher::CommandPrefix { argv } => {
                rsia_protocol::PermissionMatcherView::CommandPrefix { argv: argv.clone() }
            }
            PermissionMatcher::Path { path, access } => {
                rsia_protocol::PermissionMatcherView::Path {
                    path: path.to_string_lossy().into_owned(),
                    access: match access {
                        PathAccess::Read => rsia_protocol::PathAccess::Read,
                        PathAccess::Write => rsia_protocol::PathAccess::Write,
                    },
                }
            }
        },
        summary: suggestion.summary.clone(),
    }
}

fn option(id: &str, label: &str, tone: Option<InteractionToneWire>) -> InteractionOptionWire {
    InteractionOptionWire {
        id: id.to_string(),
        label: label.to_string(),
        tone,
    }
}
