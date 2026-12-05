//! The `provider.test` handler and its idempotent result cache.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rsia_extension::{FinishReason, ProviderError, ProviderFailure};
use rsia_protocol::{
    DomainError, ErrorCode, ErrorObject, FinishReasonView, IDEMPOTENCY_WINDOW_MS, IdempotencyKey,
    ProviderRequestShapeView, ProviderTestParams, ProviderTestView, SecretStateView,
};
use rsia_provider::request::RequestShape;
use rsia_provider::test::{
    ProviderSelection, ProviderTestError, ProviderTestOutcome, ProviderTestRequest,
    run_provider_test, select_provider,
};
use serde_json::{Value, json};

use crate::router::{ConnectionContext, DaemonShared, Handler, HandlerFuture, RequestMeta};

fn request_shape_view(shape: RequestShape) -> ProviderRequestShapeView {
    ProviderRequestShapeView {
        dialect: shape.dialect.as_str().to_string(),
        effort: shape.effort.map(|effort| effort.as_str().to_string()),
        fields: shape
            .fields
            .iter()
            .map(|field| field.as_str().to_string())
            .collect(),
        body_bytes: shape.body_bytes,
    }
}

/// Successful probe results, keyed by idempotency key.
#[derive(Default)]
pub struct TestCache {
    entries: Mutex<HashMap<String, (Instant, Value)>>,
}

impl TestCache {
    /// A fresh empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A stored result inside the ten-minute window.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<Value> {
        let mut entries = self.entries.lock().expect("provider test cache lock");
        match entries.get(key) {
            Some((stamp, value))
                if stamp.elapsed().as_millis()
                    < u128::try_from(IDEMPOTENCY_WINDOW_MS).unwrap_or(0) =>
            {
                Some(value.clone())
            }
            Some(_) => {
                entries.remove(key);
                None
            }
            None => None,
        }
    }

    /// Store one successful result.
    pub fn put(&self, key: String, value: Value) {
        let mut entries = self.entries.lock().expect("provider test cache lock");
        let window = u128::try_from(IDEMPOTENCY_WINDOW_MS).unwrap_or(0);
        entries.retain(|_, (stamp, _)| stamp.elapsed().as_millis() < window);
        entries.insert(key, (Instant::now(), value));
    }
}

/// `provider.test`.
pub struct ProviderTestHandler {
    shared: Arc<DaemonShared>,
}

impl ProviderTestHandler {
    /// A handler over the process state.
    pub fn new(shared: Arc<DaemonShared>) -> Self {
        Self { shared }
    }
}

impl Handler for ProviderTestHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: ProviderTestParams = serde_json::from_value(params).map_err(|_| {
                ErrorObject::from_code(
                    ErrorCode::InvalidParams,
                    ErrorCode::InvalidParams.default_message(),
                )
            })?;
            let key = match &meta.idempotency_key {
                Some(key) => Some(IdempotencyKey::parse(key.clone()).map_err(ErrorObject::from)?),
                None => None,
            };
            if let Some(key) = &key
                && let Some(value) = self.shared.provider_test_cache.get(key.as_str())
            {
                return Ok(value);
            }
            // One lock yields the deployment and the provider built from it,
            // so the probe can never test a deployment the daemon does not
            // serve.
            let (snapshot, _, providers) = self.shared.config.publication();
            let selected =
                select_provider(&providers, &snapshot.deployment, params.provider.as_deref())
                    .map_err(|error| selection_error(error, &self.shared))?;
            let outcome = run_provider_test(
                selected,
                &self.shared.provider_builder,
                &snapshot.deployment,
                Arc::clone(&self.shared.secrets),
                Some(self.shared.oauth.as_ref()),
                ProviderTestRequest {
                    model: params.model,
                },
            )
            .await
            .map_err(|error| map_error(error, &self.shared))?;
            let ProviderTestOutcome {
                provider_id,
                model,
                latency_ms,
                usage,
                finish_reason,
                reasoning_effort,
                secret_state,
                secret_ref,
                request_shape,
            } = outcome;
            let view = ProviderTestView {
                provider_id,
                model,
                latency_ms,
                input_tokens: usage.input_tokens,
                output_tokens: usage.output_tokens,
                finish_reason: finish_reason_view(finish_reason),
                reasoning_effort: reasoning_effort.map(|effort| effort.as_str().to_string()),
                secret_state: secret_state.map(SecretStateView::from),
                secret_ref,
                request_shape: request_shape.map(request_shape_view),
            };
            let value = serde_json::to_value(&view)
                .map_err(|error| internal(&self.shared, "provider.test encode", error))?;
            if let Some(key) = key {
                self.shared
                    .provider_test_cache
                    .put(key.as_str().to_string(), value.clone());
            }
            Ok(value)
        })
    }
}

fn finish_reason_view(reason: FinishReason) -> FinishReasonView {
    match reason {
        FinishReason::Stop => FinishReasonView::Stop,
        FinishReason::Length => FinishReasonView::Length,
        FinishReason::ToolCalls => FinishReasonView::ToolCalls,
        FinishReason::Cancelled => FinishReasonView::Cancelled,
    }
}

fn selection_error(error: ProviderSelection, shared: &DaemonShared) -> ErrorObject {
    match error {
        ProviderSelection::NotFound(provider_id) => {
            shared.log.line(&format!(
                "provider.test provider not found id={provider_id}"
            ));
            DomainError::new(
                ErrorCode::NotFound_,
                format!("provider {provider_id} is not configured"),
            )
            .with_details(json!({ "provider_id": provider_id }))
            .into()
        }
        ProviderSelection::Unavailable => DomainError::new(
            ErrorCode::ProviderUnavailable,
            ErrorCode::ProviderUnavailable.default_message(),
        )
        .with_details(json!({ "reason": "no provider configured" }))
        .into(),
    }
}

fn map_error(error: ProviderTestError, shared: &DaemonShared) -> ErrorObject {
    match error {
        ProviderTestError::Config(error) => DomainError::new(
            ErrorCode::ConfigInvalid,
            ErrorCode::ConfigInvalid.default_message(),
        )
        .with_details(json!({ "field": error.field() }))
        .into(),
        ProviderTestError::Provider(ProviderError::ProviderAuthError) => ErrorObject::from_code(
            ErrorCode::Unauthorized,
            ErrorCode::Unauthorized.default_message(),
        ),
        // A routed classification carries the same 401/403 outcome the
        // dedicated variant did before the status table was classified; the
        // probe keeps reporting it as `Unauthorized`.
        ProviderTestError::Provider(ProviderError::Classified {
            failure: ProviderFailure::Auth,
            ..
        }) => ErrorObject::from_code(
            ErrorCode::Unauthorized,
            ErrorCode::Unauthorized.default_message(),
        ),
        ProviderTestError::Provider(ProviderError::ProviderTimeout) => ErrorObject::from_code(
            ErrorCode::ProviderTimeout,
            ErrorCode::ProviderTimeout.default_message(),
        ),
        ProviderTestError::Provider(error) => {
            internal(shared, "provider.test", format!("{error:?}"))
        }
        ProviderTestError::OAuth { provider_id, error } => {
            // Only a failure that a fresh login can clear carries the hint;
            // a transient or corrupt failure would send the user to a login
            // that does not fix it.
            let hint = error
                .needs_login()
                .then(|| format!("rsia provider login {provider_id}"));
            shared.log.line(&format!(
                "provider.test oauth refresh failed provider={} class={} hint={}",
                provider_id,
                error.as_str(),
                hint.as_deref().unwrap_or("none")
            ));
            let mut details = json!({
                "reason": "oauth_refresh",
                "class": error.as_str(),
            });
            if let Some(hint) = hint {
                details["hint"] = json!(hint);
            }
            DomainError::new(
                ErrorCode::Unauthorized,
                ErrorCode::Unauthorized.default_message(),
            )
            .with_details(details)
            .into()
        }
        ProviderTestError::SecretNotReady { state, source } => {
            let state = SecretStateView::from(state);
            shared.log.line(&format!(
                "provider.test secret not ready state={} ref={source}",
                state.as_str()
            ));
            DomainError::new(
                ErrorCode::Unauthorized,
                ErrorCode::Unauthorized.default_message(),
            )
            .with_details(json!({
                "secret_state": state.as_str(),
                "secret_ref": source,
            }))
            .into()
        }
        ProviderTestError::Secret { error, source } => {
            shared.log.line(&format!(
                "provider.test secret failed error={} ref={source}",
                error.as_str()
            ));
            DomainError::new(
                ErrorCode::Unauthorized,
                ErrorCode::Unauthorized.default_message(),
            )
            .with_details(json!({
                "secret_error": error.as_str(),
                "secret_ref": source,
            }))
            .into()
        }
    }
}

fn internal(shared: &DaemonShared, context: &str, detail: impl std::fmt::Display) -> ErrorObject {
    shared.log.error(&format!("{context} failed: {detail}"));
    ErrorObject::from_code(
        ErrorCode::ProviderError,
        ErrorCode::ProviderError.default_message(),
    )
}
