//! `provider.test`: one short request through one selected provider.

use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use rsia_core::config::{ConfigError, DeploymentConfig, ReasoningEffort, RetryPolicy};
use rsia_extension::{
    CallCtx, CancelToken, CompletionRequest, DeltaSink, FinishReason, Limits, ProviderError,
    SinkClosed, Usage,
};
use rsia_protocol::{
    ContentBlock, ErrorCode, MessageId, MessageRole, MessageSource, SessionMessage, Timestamp,
};

use crate::config::{ResolveError, resolve_credential};
use crate::diagnostics::{DiagnosticEvent, ProviderDiagnostics};
use crate::oauth::{OAuthTokenManager, RefreshError};
use crate::registry::{ProviderBuilder, ProviderSet, ProviderSnapshot};
use crate::request::RequestShape;
use crate::secret::{SecretError, SecretScrubber, SecretSource, SecretState, SecretStore};

/// Why no provider could be selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderSelection {
    /// The deployment has no provider to fall back to.
    Unavailable,
    /// The requested id is not registered.
    NotFound(String),
}

/// Select one provider: explicit id, then the default pair, then the first
/// entry of the deployment.
///
/// The document order decides the fallback, not the id order, so the public
/// `[[providers]]` list stays authoritative.
///
/// # Errors
///
/// Returns [`ProviderSelection::NotFound`] for an explicit or default id that
/// is not registered, and [`ProviderSelection::Unavailable`] when the
/// deployment names no provider at all.
pub fn select_provider<'a>(
    providers: &'a ProviderSet,
    deployment: &DeploymentConfig,
    explicit: Option<&str>,
) -> Result<&'a ProviderSnapshot, ProviderSelection> {
    if let Some(id) = explicit {
        return providers
            .get(id)
            .ok_or_else(|| ProviderSelection::NotFound(id.to_owned()));
    }
    let Some(id) = deployment
        .model
        .as_ref()
        .map(|default| default.default_provider.as_str())
        .or_else(|| {
            deployment
                .providers
                .first()
                .map(|provider| provider.provider_id.as_str())
        })
    else {
        return Err(ProviderSelection::Unavailable);
    };
    providers
        .get(id)
        .ok_or_else(|| ProviderSelection::NotFound(id.to_owned()))
}

/// What the caller asked to test.
#[derive(Debug, Clone, Default)]
pub struct ProviderTestRequest {
    /// An explicit model, or the default pair / first model.
    pub model: Option<String>,
}

/// What a successful probe reports.
#[derive(Debug, Clone, PartialEq)]
pub struct ProviderTestOutcome {
    /// The provider that answered.
    pub provider_id: String,
    /// The model that was called.
    pub model: String,
    /// Wall-clock time.
    pub latency_ms: u64,
    /// Token counts.
    pub usage: Usage,
    /// Why the model stopped.
    pub finish_reason: FinishReason,
    /// The configured effort for the model, if any.
    pub reasoning_effort: Option<ReasoningEffort>,
    /// The shape of the request the probe actually sent.
    pub request_shape: Option<RequestShape>,
    /// Presence of the configured reference, when one exists and was read.
    pub secret_state: Option<SecretState>,
    /// The reference that was described, safe to show because it holds no value.
    pub secret_ref: Option<String>,
}

/// Why a probe failed.
#[derive(Debug)]
pub enum ProviderTestError {
    /// The model is not configured.
    Config(ConfigError),
    /// The provider call failed.
    Provider(ProviderError),
    /// The reference exists but cannot be read, so no request was attempted.
    SecretNotReady {
        /// The state the store reported.
        state: SecretState,
        /// The reference, which never contains the value.
        source: String,
    },
    /// Describing or reading the reference failed.
    Secret {
        /// The payload-free store error.
        error: SecretError,
        /// The reference, which never contains the value.
        source: String,
    },
    /// An OAuth bundle could not be refreshed into a usable credential.
    OAuth {
        /// The provider whose bundle failed, for the login hint.
        provider_id: String,
        /// The fixed failure class.
        error: RefreshError,
    },
}

impl ProviderTestError {
    /// Whether the provider rejected the credential, whichever shape carried
    /// the verdict.
    ///
    /// Both a direct `401`/`403` ([`ProviderError::ProviderAuthError`]) and a
    /// classified `Auth` failure map to [`ErrorCode::ProviderAuth`], so callers
    /// report one outcome for both without matching the variants themselves.
    #[must_use]
    pub fn is_auth(&self) -> bool {
        matches!(
            self,
            Self::Provider(error) if error.error_code() == Some(ErrorCode::ProviderAuth)
        )
    }
}

/// Run one probe through a freshly built provider with retries disabled.
///
/// A configured reference is described before any request: `Absent` and
/// `Unsupported` fail with [`ProviderTestError::SecretNotReady`] without a
/// network call, and only `Present` is read and used.
///
/// # Errors
///
/// Returns [`ProviderTestError::Config`] for an unlisted model,
/// [`ProviderTestError::SecretNotReady`] or [`ProviderTestError::Secret`] for
/// the reference, [`ProviderTestError::OAuth`] when a stored `oat1:` bundle
/// cannot be turned into a usable credential, and
/// [`ProviderTestError::Provider`] for every call failure.
pub async fn run_provider_test(
    snapshot: &ProviderSnapshot,
    builder: &ProviderBuilder,
    deployment: &DeploymentConfig,
    store: Arc<dyn SecretStore>,
    oauth: Option<&OAuthTokenManager>,
    request: ProviderTestRequest,
) -> Result<ProviderTestOutcome, ProviderTestError> {
    let model = select_model(snapshot, deployment, request.model)?;
    let spec = snapshot
        .config
        .models
        .iter()
        .find(|spec| spec.model == model)
        .ok_or_else(|| {
            ProviderTestError::Config(ConfigError::invalid("model", "model is not listed"))
        })?;
    let resolved = resolve_reference(snapshot, store, oauth).await?;
    let retry = RetryPolicy {
        max_retries: 0,
        stream_replays: 0,
        ..snapshot.config.retry.clone()
    };
    let capture = Arc::new(ShapeCapture {
        inner: Arc::clone(&builder.diagnostics),
        last: Mutex::new(None),
    });
    let probe_builder = ProviderBuilder {
        transport: Arc::clone(&builder.transport),
        diagnostics: Arc::clone(&capture) as Arc<dyn ProviderDiagnostics>,
        limits_observer: builder.limits_observer.clone(),
    };
    let provider = probe_builder
        .build_with_retry(&snapshot.config, retry)
        .map_err(ProviderTestError::Provider)?;
    let mut call = CompletionRequest::new(model.clone(), vec![user_message()], Vec::new(), 16)
        .with_message_id(MessageId::new());
    call.credential = resolved.credential;
    let limits = Limits::new(snapshot.config.timeouts.total_ms.min(30_000), 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let started = Instant::now();
    let completion = provider
        .complete(call, &NullSink, &ctx)
        .await
        .map_err(ProviderTestError::Provider)?;
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let text = completion
        .message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<String>();
    let ok = !text.is_empty()
        || matches!(
            completion.finish_reason,
            FinishReason::Stop | FinishReason::Length
        );
    if !ok {
        return Err(ProviderTestError::Provider(ProviderError::InternalError));
    }
    Ok(ProviderTestOutcome {
        provider_id: snapshot.config.provider_id.clone(),
        model,
        latency_ms,
        usage: completion.usage,
        finish_reason: completion.finish_reason,
        reasoning_effort: spec.reasoning.as_ref().map(|reasoning| reasoning.effort),
        request_shape: capture.captured(),
        secret_state: resolved.state,
        secret_ref: resolved.reference,
    })
}

/// Passes every event through and remembers the last request shape.
struct ShapeCapture {
    inner: Arc<dyn ProviderDiagnostics>,
    last: Mutex<Option<RequestShape>>,
}

impl ShapeCapture {
    fn captured(&self) -> Option<RequestShape> {
        self.last
            .lock()
            .expect("the shape capture lock is never held across a panic")
            .clone()
    }

    fn remember(&self, shape: &RequestShape) {
        *self
            .last
            .lock()
            .expect("the shape capture lock is never held across a panic") = Some(shape.clone());
    }
}

impl ProviderDiagnostics for ShapeCapture {
    fn record(&self, event: DiagnosticEvent) {
        if let Some(shape) = &event.request_shape {
            self.remember(shape);
        }
        self.inner.record(event);
    }
}

/// The outcome of describing and resolving one configured reference.
struct ResolvedReference {
    credential: Option<rsia_extension::CredentialHandle>,
    state: Option<SecretState>,
    reference: Option<String>,
}

/// Describe the configured reference, then resolve it only when present.
///
/// Returns the credential, the reported state, and the reference string. All
/// three are `None` when the provider has no reference.
async fn resolve_reference(
    snapshot: &ProviderSnapshot,
    store: Arc<dyn SecretStore>,
    oauth: Option<&OAuthTokenManager>,
) -> Result<ResolvedReference, ProviderTestError> {
    let Some(raw) = snapshot.config.secret_ref.as_deref() else {
        return Ok(ResolvedReference {
            credential: None,
            state: None,
            reference: None,
        });
    };
    let source = SecretSource::parse(raw, &snapshot.config.provider_id)
        .map_err(ProviderTestError::Config)?;
    let reference = source.ref_string();
    let state = store
        .describe(&source)
        .map_err(|error| ProviderTestError::Secret {
            error,
            source: reference.clone(),
        })?;
    if state != SecretState::Present {
        return Err(ProviderTestError::SecretNotReady {
            state,
            source: reference,
        });
    }
    let scrubber = SecretScrubber::new();
    let credential = resolve_credential(&snapshot.config, store, &scrubber, oauth)
        .await
        .map_err(|error| match error {
            ResolveError::Config(error) => ProviderTestError::Config(error),
            ResolveError::Secret(error) => ProviderTestError::Secret {
                error,
                source: reference.clone(),
            },
            ResolveError::OAuth(error) => ProviderTestError::OAuth {
                provider_id: snapshot.config.provider_id.clone(),
                error,
            },
        })?;
    Ok(ResolvedReference {
        credential,
        state: Some(state),
        reference: Some(reference),
    })
}

fn select_model(
    snapshot: &ProviderSnapshot,
    deployment: &DeploymentConfig,
    explicit: Option<String>,
) -> Result<String, ProviderTestError> {
    let models = &snapshot.config.models;
    if let Some(model) = explicit {
        if models.iter().any(|spec| spec.model == model) {
            return Ok(model);
        }
        return Err(ProviderTestError::Config(ConfigError::invalid(
            "model",
            "model is not listed under the configured provider",
        )));
    }
    if let Some(default) = &deployment.model
        && default.default_provider == snapshot.config.provider_id
        && models
            .iter()
            .any(|spec| spec.model == default.default_model)
    {
        return Ok(default.default_model.clone());
    }
    models
        .first()
        .map(|spec| spec.model.clone())
        .ok_or_else(|| {
            ProviderTestError::Config(ConfigError::invalid("model", "no model configured"))
        })
}

fn user_message() -> SessionMessage {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0);
    SessionMessage::new(
        MessageId::new(),
        MessageRole::User,
        vec![ContentBlock::Text {
            text: "ping".into(),
        }],
        MessageSource {
            producer: "provider-test".into(),
            form: None,
        },
        None,
        false,
        Timestamp::from_millis(millis),
    )
    .expect("a user message without a tool call id is legal")
}

struct NullSink;

impl DeltaSink for NullSink {
    fn text(&self, _delta: &str) -> Result<(), SinkClosed> {
        Ok(())
    }

    fn reasoning(&self, _delta: &str) -> Result<(), SinkClosed> {
        Ok(())
    }

    fn tool_call(&self, _delta: &rsia_extension::ToolCallDelta) -> Result<(), SinkClosed> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::{DiagnosticOutcome, NoDiagnostics};

    #[derive(Default)]
    struct Counter {
        events: Mutex<usize>,
    }

    impl Counter {
        fn count(&self) -> usize {
            *self.events.lock().expect("counter lock")
        }
    }

    impl ProviderDiagnostics for Counter {
        fn record(&self, _event: DiagnosticEvent) {
            *self.events.lock().expect("counter lock") += 1;
        }
    }

    fn shape(body_bytes: u64) -> RequestShape {
        RequestShape {
            dialect: rsia_core::config::ReasoningFormat::OpenRouter,
            effort: None,
            fields: Vec::new(),
            body_bytes,
        }
    }

    fn event(request_shape: Option<RequestShape>) -> DiagnosticEvent {
        DiagnosticEvent {
            provider_id: "p".into(),
            model: "m".into(),
            status: None,
            attempt: 0,
            elapsed_ms: 0,
            body_excerpt: None,
            parse_failures: 0,
            dropped_tool_calls: 0,
            finish_reason: None,
            turn_id: None,
            outcome: DiagnosticOutcome::Ok,
            saw_done: false,
            request_shape,
        }
    }

    #[test]
    fn shape_capture_forwards_each_event_once_and_keeps_the_last_shape() {
        let inner = Arc::new(Counter::default());
        let capture = ShapeCapture {
            inner: Arc::clone(&inner) as Arc<dyn ProviderDiagnostics>,
            last: Mutex::new(None),
        };
        capture.record(event(Some(shape(1))));
        capture.record(event(None));
        capture.record(event(Some(shape(2))));
        assert_eq!(inner.count(), 3);
        assert_eq!(capture.captured(), Some(shape(2)));
    }

    #[test]
    fn an_event_without_a_shape_does_not_clear_the_captured_shape() {
        let capture = ShapeCapture {
            inner: Arc::new(NoDiagnostics),
            last: Mutex::new(None),
        };
        capture.record(event(Some(shape(1))));
        capture.record(event(None));
        assert_eq!(capture.captured(), Some(shape(1)));
    }
}
