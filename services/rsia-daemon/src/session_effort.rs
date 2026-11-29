//! Session-scoped reasoning-effort overrides (spec 60.20 §3.3–§3.4).
//!
//! An override is not a session binding: it is a projection of the session
//! event log. The last `session.effort` custom event decides the level, a
//! `{"reset": true}` payload clears it, and a daemon restart rebuilds it by
//! replaying the log. The in-process map only saves the replay.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use rsia_core::EventStore;
use rsia_core::config::{ReasoningEffort, effective_reasoning};
use rsia_protocol::{
    DomainError, EffortSourceView, ErrorCode, ErrorObject, ModelSourceView, SESSION_EFFORT_KIND,
    SessionEffortParams, SessionEffortView, SessionEvent, SessionId,
};
use rsia_storage::{IdempotentCommand, execute};
use serde_json::{Value, json};

use crate::config_models::catalog;
use crate::router::{ConnectionContext, Handler, HandlerFuture, RequestMeta};
use crate::sync::lock;
use crate::turn::TurnRuntime;

/// The level a session's last `session.effort` event selects, or `None`.
type Level = Option<ReasoningEffort>;

/// The session-to-override projection shared by the handler and `turn.start`.
pub struct SessionEffortOverrides {
    events: Arc<dyn EventStore>,
    /// `Some(None)` means the log was read and carries no override; an absent
    /// key means the log has not been read in this process yet.
    cache: Mutex<BTreeMap<SessionId, Level>>,
    locks: Mutex<BTreeMap<SessionId, Arc<Mutex<()>>>>,
}

impl SessionEffortOverrides {
    /// An empty projection over `events`.
    #[must_use]
    pub fn new(events: Arc<dyn EventStore>) -> Self {
        Self {
            events,
            cache: Mutex::new(BTreeMap::new()),
            locks: Mutex::new(BTreeMap::new()),
        }
    }

    /// The current override for `session`, reading the log on a cache miss.
    ///
    /// # Errors
    ///
    /// Returns the store error when the log cannot be read.
    pub fn current(&self, session: SessionId) -> Result<Level, rsia_core::StorageError> {
        if let Some(cached) = lock(&self.cache).get(&session) {
            return Ok(*cached);
        }
        let mut selected: Level = None;
        crate::turn::read_pages(&*self.events, session, |page| {
            for event in page {
                let SessionEvent::Custom { kind, payload, .. } = &event.event else {
                    continue;
                };
                if kind != SESSION_EFFORT_KIND {
                    continue;
                }
                if payload.get("reset").and_then(Value::as_bool) == Some(true) {
                    selected = None;
                } else if let Some(effort) = payload
                    .get("effort")
                    .and_then(Value::as_str)
                    .and_then(ReasoningEffort::parse)
                {
                    selected = Some(effort);
                }
            }
        })?;
        // A handler may have committed a newer override while this read was
        // scanning. Prefer the cache that already holds the newer result
        // instead of overwriting it with this stale scan.
        Ok(*lock(&self.cache).entry(session).or_insert(selected))
    }

    /// Record the level this process just wrote, or `None` after a reset.
    pub fn set(&self, session: SessionId, level: Level) {
        lock(&self.cache).insert(session, level);
    }

    /// The mutex serializing read-decide-append for one session.
    #[must_use]
    pub fn lock_session(&self, session: SessionId) -> Arc<Mutex<()>> {
        Arc::clone(
            lock(&self.locks)
                .entry(session)
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }
}

/// `session.effort` (spec 60.20 §3.3).
pub struct SessionEffortHandler {
    runtime: Arc<TurnRuntime>,
}

impl SessionEffortHandler {
    /// A handler over the process turn runtime.
    #[must_use]
    pub fn new(runtime: Arc<TurnRuntime>) -> Self {
        Self { runtime }
    }

    fn decide(
        &self,
        params: &SessionEffortParams,
        idempotency_key: Option<&str>,
    ) -> Result<Value, DomainError> {
        let requested = ReasoningEffort::parse(&params.effort).ok_or_else(|| {
            DomainError::new(
                ErrorCode::Validation_,
                "effort must be one of off, low, medium, high",
            )
            .with_details(json!({ "field": "effort" }))
        })?;
        let binding = self
            .runtime
            .registry
            .session_binding(params.session_id)
            .map_err(DomainError::from)?;
        let (snapshot, _generation) = self.runtime.config.snapshot();
        let catalogue = catalog(&snapshot, binding.agent_id.clone()).map_err(DomainError::from)?;

        // The effective model is the one a new turn would run: an offered
        // session model override wins over the catalogue's current pair, and
        // an agent pin is never overridden (spec 60.19 §3.5).
        let pair = if catalogue.source != ModelSourceView::AgentPinned {
            let override_pair =
                self.runtime
                    .session_models
                    .current(params.session_id)
                    .ok()
                    .flatten()
                    .filter(|(provider_id, model)| {
                        catalogue.choices.iter().any(|choice| {
                            &choice.provider_id == provider_id && &choice.model == model
                        })
                    });
            override_pair.or_else(|| {
                catalogue
                    .current
                    .as_ref()
                    .map(|choice| (choice.provider_id.clone(), choice.model.clone()))
            })
        } else {
            catalogue
                .current
                .as_ref()
                .map(|choice| (choice.provider_id.clone(), choice.model.clone()))
        };
        let Some((provider_id, model_name)) = pair else {
            return Err(
                DomainError::new(ErrorCode::Validation_, "no model pair configured")
                    .with_details(json!({ "field": "model" })),
            );
        };
        let model = snapshot
            .deployment
            .providers
            .iter()
            .find(|provider| provider.provider_id == provider_id)
            .and_then(|provider| provider.models.iter().find(|m| m.model == model_name))
            .ok_or_else(|| {
                DomainError::new(
                    ErrorCode::Validation_,
                    format!("model {provider_id}/{model_name} is not in the catalogue"),
                )
                .with_details(json!({ "field": "model" }))
            })?;
        if let Some(reasoning) = &model.reasoning
            && Some(requested) != model.reasoning.as_ref().map(|r| r.effort)
            && !reasoning.supports(requested)
        {
            return Err(DomainError::new(
                ErrorCode::Validation_,
                format!(
                    "effort {} is not supported by {provider_id}/{model_name}",
                    requested.as_str()
                ),
            )
            .with_details(json!({ "field": "effort" })));
        }
        let default = effective_reasoning(model).map(|effective| effective.effort);

        let session_lock = self.runtime.session_efforts.lock_session(params.session_id);
        let _guard = lock(&session_lock);
        let current = self
            .runtime
            .session_efforts
            .current(params.session_id)
            .map_err(|error| {
                DomainError::new(
                    ErrorCode::InternalError,
                    format!("session log read failed: {error}"),
                )
            })?;

        let run = || {
            // Implicit clear takes priority: selecting the model default ends
            // an override even when the two levels happen to be equal.
            if default == Some(requested) {
                if current.is_some() {
                    self.runtime
                        .writer
                        .append(
                            params.session_id,
                            None,
                            SessionEvent::Custom {
                                kind: SESSION_EFFORT_KIND.into(),
                                payload: json!({ "reset": true }),
                                display: false,
                            },
                        )
                        .map_err(storage_error)?;
                    self.runtime.session_efforts.set(params.session_id, None);
                }
                return view(default, EffortSourceView::ModelDefault);
            }
            if current == Some(requested) {
                return view(Some(requested), EffortSourceView::SessionOverride);
            }
            self.runtime
                .writer
                .append(
                    params.session_id,
                    None,
                    SessionEvent::Custom {
                        kind: SESSION_EFFORT_KIND.into(),
                        payload: json!({ "effort": requested.as_str() }),
                        display: false,
                    },
                )
                .map_err(storage_error)?;
            self.runtime
                .session_efforts
                .set(params.session_id, Some(requested));
            view(Some(requested), EffortSourceView::SessionOverride)
        };

        let Some(key) = idempotency_key else {
            return run();
        };
        let key = rsia_protocol::IdempotencyKey::parse(key)?;
        let scoped = json!({
            "session_id": params.session_id.to_string(),
            "effort": params.effort,
        });
        let command = IdempotentCommand {
            agent_id: binding.agent_id,
            key: &key,
            method: "session.effort",
            params: &scoped,
        };
        execute(
            self.runtime.idempotency.as_ref(),
            self.runtime.clock.now(),
            &command,
            run,
        )
    }
}

impl Handler for SessionEffortHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: SessionEffortParams = serde_json::from_value(params)
                .map_err(|_| ErrorObject::from_code(ErrorCode::InvalidParams, "invalid params"))?;
            self.decide(&params, meta.idempotency_key.as_deref())
                .map_err(ErrorObject::from)
        })
    }
}

/// Encode the effective level and its source.
fn view(level: Option<ReasoningEffort>, source: EffortSourceView) -> Result<Value, DomainError> {
    serde_json::to_value(SessionEffortView {
        effort: level.map(|level| level.as_str().to_string()),
        source,
    })
    .map_err(|_| DomainError::new(ErrorCode::InternalError, "session.effort result encode"))
}

fn storage_error(error: rsia_core::StorageError) -> DomainError {
    DomainError::new(
        ErrorCode::InternalError,
        format!("session log append failed: {error}"),
    )
}
