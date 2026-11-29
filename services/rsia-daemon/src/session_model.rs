//! Session-scoped model overrides (spec 60.19 §3.3–§3.4).
//!
//! An override is not a session binding: it is a projection of the session
//! event log. The last `session.model` custom event decides the pair, a
//! `{"reset": true}` payload clears it, and a daemon restart rebuilds it by
//! replaying the log. The in-process map only saves the replay.
//!
//! Spec 150 adds an optional `alias` to `session.model`. The alias is resolved
//! exactly once, at this service entry, against the published alias table; the
//! persisted identity, the idempotency scope, and every reply still carry only
//! the concrete `(provider_id, model)` pair.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use rsia_core::EventStore;
use rsia_protocol::{
    DomainError, ErrorCode, ErrorObject, ModelSourceView, SESSION_MODEL_KIND, SessionEvent,
    SessionId, SessionModelParams, SessionModelView,
};
use rsia_storage::{IdempotentCommand, execute};
use serde_json::{Value, json};

use crate::config_models::{catalog, deployment_pair, deployment_source};
use crate::router::{ConnectionContext, Handler, HandlerFuture, RequestMeta};
use crate::sync::lock;
use crate::turn::TurnRuntime;

/// The pair a session's last `session.model` event selects, or `None`.
type Pair = Option<(String, String)>;

/// The session-to-override projection shared by the handler and `turn.start`.
pub struct SessionModelOverrides {
    events: Arc<dyn EventStore>,
    /// `Some(None)` means the log was read and carries no override; an absent
    /// key means the log has not been read in this process yet.
    cache: Mutex<BTreeMap<SessionId, Pair>>,
    locks: Mutex<BTreeMap<SessionId, Arc<Mutex<()>>>>,
}

impl SessionModelOverrides {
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
    pub fn current(&self, session: SessionId) -> Result<Pair, rsia_core::StorageError> {
        if let Some(cached) = lock(&self.cache).get(&session) {
            return Ok(cached.clone());
        }
        let mut selected: Pair = None;
        crate::turn::read_pages(&*self.events, session, |page| {
            for event in page {
                let SessionEvent::Custom { kind, payload, .. } = &event.event else {
                    continue;
                };
                if kind != SESSION_MODEL_KIND {
                    continue;
                }
                if payload.get("reset").and_then(Value::as_bool) == Some(true) {
                    selected = None;
                } else if let (Some(provider_id), Some(model)) = (
                    payload.get("provider_id").and_then(Value::as_str),
                    payload.get("model").and_then(Value::as_str),
                ) {
                    selected = Some((provider_id.to_string(), model.to_string()));
                }
            }
        })?;
        // A handler may have committed a newer override while this read was
        // scanning. Prefer the cache that already holds the newer result
        // instead of overwriting it with this stale scan.
        Ok(lock(&self.cache).entry(session).or_insert(selected).clone())
    }

    /// Record the pair this process just wrote, or `None` after a reset.
    pub fn set(&self, session: SessionId, pair: Pair) {
        lock(&self.cache).insert(session, pair);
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

/// `session.model` (spec 60.19 §3.3).
pub struct SessionModelHandler {
    runtime: Arc<TurnRuntime>,
}

/// The target a caller asks for: a concrete pair or one deployment alias.
pub(crate) enum SessionModelTarget<'a> {
    Pair {
        provider_id: &'a str,
        model: &'a str,
    },
    Alias(&'a str),
}

/// Set the session model override for `target` (spec 60.19 §3.3, spec 150).
///
/// # Errors
///
/// Returns the validation or storage error the 60.19 path would report. An
/// alias that is not in the published table is `Validation_` and never falls
/// back to a literal model id.
pub(crate) fn set(
    runtime: &TurnRuntime,
    session_id: SessionId,
    target: SessionModelTarget<'_>,
    idempotency_key: Option<&str>,
) -> Result<SessionModelView, DomainError> {
    let binding = runtime
        .registry
        .session_binding(session_id)
        .map_err(DomainError::from)?;
    let (snapshot, _generation) = runtime.config.snapshot();

    // 150: resolve the alias once, at the service entry. This lookup is exact
    // and does not fall back to a literal model id (spec 150 §3.1 rule 4).
    let (provider_id, model) = match target {
        SessionModelTarget::Pair { provider_id, model } => {
            (provider_id.to_owned(), model.to_owned())
        }
        SessionModelTarget::Alias(alias) => snapshot
            .deployment
            .model_aliases
            .get(alias)
            .map(|binding| (binding.provider_id.clone(), binding.model.clone()))
            .ok_or_else(|| {
                DomainError::new(
                    ErrorCode::Validation_,
                    format!("unknown model alias {alias}"),
                )
                .with_details(json!({ "field": "alias" }))
            })?,
    };

    let catalogue = catalog(&snapshot, binding.agent_id.clone()).map_err(DomainError::from)?;

    if catalogue.source == ModelSourceView::AgentPinned {
        return Err(DomainError::new(
            ErrorCode::Validation_,
            "model is pinned by the agent binding",
        )
        .with_details(json!({ "field": "model" })));
    }
    let offered_provider = catalogue
        .choices
        .iter()
        .any(|choice| choice.provider_id == provider_id);
    if !offered_provider {
        return Err(DomainError::new(
            ErrorCode::Validation_,
            format!("unknown provider {provider_id}"),
        )
        .with_details(json!({ "field": "provider_id" })));
    }
    let offered_pair = catalogue
        .choices
        .iter()
        .any(|choice| choice.provider_id == provider_id && choice.model == model);
    if !offered_pair {
        return Err(DomainError::new(
            ErrorCode::Validation_,
            format!("model {model} is not offered by provider {provider_id}"),
        )
        .with_details(json!({ "field": "model" })));
    }
    let deployment = deployment_pair(&snapshot).ok_or_else(|| {
        DomainError::new(
            ErrorCode::Validation_,
            "no deployment model pair configured",
        )
        .with_details(json!({ "field": "model" }))
    })?;

    let requested = (provider_id.clone(), model.clone());
    let session_lock = runtime.session_models.lock_session(session_id);
    let _guard = lock(&session_lock);
    let current_override = runtime
        .session_models
        .current(session_id)
        .map_err(|error| {
            DomainError::new(
                ErrorCode::InternalError,
                format!("session log read failed: {error}"),
            )
        })?;
    let effective = current_override
        .clone()
        .unwrap_or_else(|| deployment.clone());
    let effective_source = if current_override.is_some() {
        ModelSourceView::SessionOverride
    } else {
        deployment_source(&snapshot)
    };

    if requested == effective {
        return Ok(view(&effective, effective_source));
    }

    let run = || {
        if requested == deployment {
            if current_override.is_some() {
                runtime
                    .writer
                    .append(
                        session_id,
                        None,
                        SessionEvent::Custom {
                            kind: SESSION_MODEL_KIND.into(),
                            payload: json!({ "reset": true }),
                            display: false,
                        },
                    )
                    .map_err(storage_error)?;
                runtime.session_models.set(session_id, None);
            }
            encode(view(&deployment, deployment_source(&snapshot)))
        } else {
            runtime
                .writer
                .append(
                    session_id,
                    None,
                    SessionEvent::Custom {
                        kind: SESSION_MODEL_KIND.into(),
                        payload: json!({
                            "provider_id": requested.0,
                            "model": requested.1,
                        }),
                        display: false,
                    },
                )
                .map_err(storage_error)?;
            runtime
                .session_models
                .set(session_id, Some(requested.clone()));
            encode(view(&requested, ModelSourceView::SessionOverride))
        }
    };

    let scoped = json!({
        "session_id": session_id.to_string(),
        "provider_id": &provider_id,
        "model": &model,
    });
    let value = match idempotency_key {
        None => run()?,
        Some(key) => {
            let key = rsia_protocol::IdempotencyKey::parse(key)?;
            let command = IdempotentCommand {
                agent_id: binding.agent_id,
                key: &key,
                method: "session.model",
                params: &scoped,
            };
            execute(
                runtime.idempotency.as_ref(),
                runtime.clock.now(),
                &command,
                run,
            )?
        }
    };
    serde_json::from_value(value)
        .map_err(|_| DomainError::new(ErrorCode::InternalError, "session.model result decode"))
}

impl SessionModelHandler {
    /// A handler over the process turn runtime.
    #[must_use]
    pub fn new(runtime: Arc<TurnRuntime>) -> Self {
        Self { runtime }
    }
}

impl Handler for SessionModelHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params = rsia_protocol::validate_params::<SessionModelParams>(&params)
                .map_err(ErrorObject::from)?;
            let target = match (
                params.alias.as_deref(),
                params.provider_id.as_deref(),
                params.model.as_deref(),
            ) {
                (Some(alias), None, None) => SessionModelTarget::Alias(alias),
                (None, Some(provider_id), Some(model)) => {
                    SessionModelTarget::Pair { provider_id, model }
                }
                _ => {
                    return Err(ErrorObject::from(DomainError::new(
                        ErrorCode::InvalidParams,
                        "exactly one of alias or provider_id with model is required",
                    )));
                }
            };
            let view = set(
                &self.runtime,
                params.session_id,
                target,
                meta.idempotency_key.as_deref(),
            )
            .map_err(ErrorObject::from)?;
            serde_json::to_value(view).map_err(|_| {
                ErrorObject::from(DomainError::new(
                    ErrorCode::InternalError,
                    "session.model result encode",
                ))
            })
        })
    }
}

/// The effective pair and its source as a typed view.
fn view(pair: &(String, String), source: ModelSourceView) -> SessionModelView {
    SessionModelView {
        provider_id: pair.0.clone(),
        model: pair.1.clone(),
        source,
    }
}

/// Encode a view for the idempotency closure, whose result is a `Value`.
fn encode(view: SessionModelView) -> Result<Value, DomainError> {
    serde_json::to_value(view)
        .map_err(|_| DomainError::new(ErrorCode::InternalError, "session.model result encode"))
}

fn storage_error(error: rsia_core::StorageError) -> DomainError {
    DomainError::new(
        ErrorCode::InternalError,
        format!("session log append failed: {error}"),
    )
}
