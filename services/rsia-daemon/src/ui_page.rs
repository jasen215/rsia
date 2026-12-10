//! `session.ui_page`: a consistent read-only projection of one session's
//! transcript plus paging (spec 60.0 §4 and §5).
//!
//! The projection walks committed events in `seq` order and produces stable
//! semantic nodes. Paging takes the newest `limit` nodes and never splits a
//! `seq` boundary, so two adjacent pages share no node and leave no gap.

use std::sync::Arc;

use rsia_core::domain::Session;
use rsia_core::turn::SessionMeter;
use rsia_protocol::ui_page::{UiFactsWire, UiNodeWire, UiPageWire};
use rsia_protocol::{ContextForm, Event, MessageRole, SessionEvent, TurnId};
use serde_json::Value;

use crate::handlers::{
    RegistryHandle, decode_params as decode, encode, not_implemented, opaque_internal, registry,
    wire,
};
use crate::router::{ConnectionContext, Handler, HandlerFuture, RequestMeta};
use crate::turn::{TurnRuntime, read_pages};
use crate::ui_facts::{build_facts, model_view_from_snapshot};

/// The default number of nodes in one page.
pub const UI_PAGE_DEFAULT_LIMIT: usize = 50;
/// The largest number of nodes one page may carry.
pub const UI_PAGE_MAX_LIMIT: usize = 200;

/// The longest title the projection keeps, in characters.
const TITLE_MAX_CHARS: usize = 80;

/// Everything one page read needs.
pub struct UiPageRequest<'a> {
    pub session: &'a Session,
    pub events: &'a [Event],
    pub active_turn: Option<TurnId>,
    pub title: String,
    pub facts: UiFactsWire,
    pub before_seq: Option<u64>,
    pub limit: usize,
}

/// Project `events` and page the result.
#[must_use]
pub fn build_ui_page(request: UiPageRequest<'_>) -> UiPageWire {
    let last_seq = request.session.last_seq;
    // Filter before projecting so a tool result above `last_seq` cannot leak
    // into the status of a node visible on this page.
    let visible: Vec<Event> = request
        .events
        .iter()
        .filter(|event| event.seq <= last_seq)
        .cloned()
        .collect();
    let mut nodes = project_nodes(&visible, request.active_turn);
    if let Some(before) = request.before_seq {
        nodes.retain(|node| node.seq < before);
    }

    let limit = request.limit.clamp(1, UI_PAGE_MAX_LIMIT);
    let mut start = nodes.len().saturating_sub(limit);
    if start < nodes.len() {
        // Never split nodes that share the boundary seq.
        let boundary = nodes[start].seq;
        while start > 0 && nodes[start - 1].seq == boundary {
            start -= 1;
        }
    }
    let has_more = start > 0;
    // Spec 60.0 §5 rule 3: the bound is the page's smallest node seq. The test
    // for a boundary that was extended backwards still expects the bound even
    // though no untaken node remains.
    let next_before_seq = nodes.get(start).map(|node| node.seq);
    nodes.drain(..start);

    UiPageWire {
        session_id: request.session.id,
        agent_id: request.session.agent_id.clone(),
        workspace_id: request.session.workspace_id.clone(),
        title: request.title,
        security_profile: request.session.security_profile.clone(),
        last_seq,
        nodes,
        facts: request.facts,
        has_more,
        next_before_seq,
    }
}

/// Project committed events onto stable semantic nodes.
///
/// The construction rules live in [`rsia_ui_model::project`], shared with the
/// client Mapper, so a replayed notification and this page cannot disagree
/// (spec 60.8 §4 and AC-8).
#[must_use]
pub fn project_nodes(events: &[Event], active_turn: Option<TurnId>) -> Vec<UiNodeWire> {
    let mut projector = rsia_ui_model::project::TranscriptProjector::new();
    for event in events {
        projector.push(event);
    }
    projector
        .finish(active_turn)
        .into_iter()
        .map(rsia_ui_model::wire::to_wire)
        .collect()
}

/// The first user message's first text line, else the short session id.
#[must_use]
pub fn derive_title(session: &Session, events: &[Event]) -> String {
    let first = events
        .iter()
        .filter(|event| event.seq <= session.last_seq)
        .filter_map(|event| match &event.event {
            // The p57 follow-up poke is a synthetic user message; it must not
            // become the session title (spec 57 rule 13).
            SessionEvent::Message(message)
                if message.role == MessageRole::User
                    && message.source.form != Some(ContextForm::Snapshot)
                    && message.source.producer != rsia_core::todo::TODO_FOLLOW_UP_PRODUCER =>
            {
                Some((event.seq, message))
            }
            _ => None,
        })
        .min_by_key(|(seq, _)| *seq);
    if let Some((_, message)) = first
        && let Some(text) = rsia_ui_model::project::first_text(&message.content)
        && let Some(line) = text.lines().next()
        && !line.trim_end().is_empty()
    {
        return line.trim_end().chars().take(TITLE_MAX_CHARS).collect();
    }
    session.id.to_string().chars().take(8).collect()
}

/// `session.ui_page`: a read-only consistent page plus live facts.
pub struct SessionUiPageHandler {
    registry: RegistryHandle,
    turn: Option<Arc<TurnRuntime>>,
}

impl SessionUiPageHandler {
    /// A handler over the registry and turn runtime, or one reporting
    /// `NotImplemented` when either is absent.
    #[must_use]
    pub fn new(registry: RegistryHandle, turn: Option<Arc<TurnRuntime>>) -> Self {
        Self { registry, turn }
    }
}

impl Handler for SessionUiPageHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let registry = registry(&self.registry)?;
            let turn = self.turn.clone().ok_or_else(not_implemented)?;
            let params: rsia_protocol::SessionUiPageParams = decode(params)?;
            let session = registry.get_session(params.session_id).map_err(wire)?;

            let mut events = Vec::new();
            read_pages(turn.events.as_ref(), params.session_id, |page| {
                events.extend_from_slice(page);
            })
            .map_err(|error| {
                turn.log
                    .error(&format!("session.ui_page read failed: {error}"));
                opaque_internal()
            })?;

            let title = derive_title(&session, &events);
            let active_turn = turn.active.active(session.id);
            let (snapshot, _) = turn.config.snapshot();
            let (model, context_window) = model_view_from_snapshot(&snapshot);
            let usage = turn.session_meter.usage(session.id);
            let pending = turn.approvals.broker().pending_views(session.id);
            let limit = params.limit.map_or(UI_PAGE_DEFAULT_LIMIT, |limit| {
                usize::from(limit).clamp(1, UI_PAGE_MAX_LIMIT)
            });
            encode(build_ui_page(UiPageRequest {
                session: &session,
                events: &events,
                active_turn,
                title,
                facts: build_facts(
                    &events,
                    &usage,
                    model,
                    context_window,
                    active_turn,
                    &pending,
                ),
                before_seq: params.before_seq,
                limit,
            }))
        })
    }
}
