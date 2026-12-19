//! The `openai_compatible` adapter.

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use rsia_core::config::{ProviderConfig, ProviderKind, RetryPolicy};
use rsia_core::context::model_limits::ModelLimitsObserver;
use rsia_core::sse::{MAX_EVENT_BYTES, SseDecoder, SseError};
use rsia_extension::{
    CallCtx, Completion, CompletionRequest, DeltaSink, Provider, ProviderError, ProviderId,
    RetryFailure, SeamFuture, SinkClosed,
};
use rsia_protocol::MessageId;
use tokio::time::Instant;

use crate::diagnostics::{DiagnosticEvent, DiagnosticOutcome, ProviderDiagnostics};
use crate::exchange::{open_stream, redact};
use crate::request::{RequestShape, build_headers, build_request_body, endpoint_url};
use crate::retry::replayable_stream_failure;
use crate::stream::{Delta, Ingest, StreamAssembler};
use crate::transport::{HttpRequest, Transport};

/// The one real provider. It owns no credential and writes no events.
pub struct OpenAiCompatibleProvider {
    config: Arc<ProviderConfig>,
    transport: Arc<dyn Transport>,
    diagnostics: Arc<dyn ProviderDiagnostics>,
    retry_override: Option<RetryPolicy>,
    limits_observer: Option<Arc<dyn ModelLimitsObserver>>,
}

impl OpenAiCompatibleProvider {
    /// Build a provider for a validated config.
    ///
    /// # Errors
    ///
    /// Returns `ProviderCapability` for an unknown `kind`.
    pub fn new(
        config: Arc<ProviderConfig>,
        transport: Arc<dyn Transport>,
        diagnostics: Arc<dyn ProviderDiagnostics>,
    ) -> Result<Self, ProviderError> {
        ProviderKind::parse(&config.kind).ok_or(ProviderError::ProviderCapability)?;
        Ok(Self {
            config,
            transport,
            diagnostics,
            retry_override: None,
            limits_observer: None,
        })
    }

    /// Replace the configured retry policy for this instance.
    #[must_use]
    pub fn with_retry_override(mut self, retry: RetryPolicy) -> Self {
        self.retry_override = Some(retry);
        self
    }

    /// Report every response's limit headers to `observer`.
    #[must_use]
    pub fn with_limits_observer(mut self, observer: Arc<dyn ModelLimitsObserver>) -> Self {
        self.limits_observer = Some(observer);
        self
    }

    async fn run(
        &self,
        request: CompletionRequest,
        sink: &dyn DeltaSink,
        ctx: &CallCtx<'_>,
    ) -> Result<Completion, ProviderError> {
        let started = Instant::now();
        let config = &self.config;
        // The kernel owns message identity. An adapter that invented an id
        // would make the streaming notification and the log disagree, so a
        // missing id fails before any transport call (p38.0 §3.3).
        let message_id = request
            .message_id
            .ok_or_else(|| self.fail(ctx, &request.model, started, ProviderError::InternalError))?;
        if ProviderKind::parse(&config.kind).is_none() {
            return Err(self.fail(
                ctx,
                &request.model,
                started,
                ProviderError::ProviderCapability,
            ));
        }
        let spec = config
            .models
            .iter()
            .find(|spec| spec.model == request.model)
            .ok_or_else(|| self.fail(ctx, &request.model, started, ProviderError::InternalError))?;
        // The rule-7 send check reads the one merge rule; under 32.6 §3.1 v2
        // the declaration list only enables, so this can never fire today —
        // it stays as the enforcement seam if a disable path returns.
        if !request.tools.is_empty() {
            let effective = rsia_core::config::resolve_effective_capabilities(spec, None);
            if !effective.tools {
                return Err(self.fail(
                    ctx,
                    &request.model,
                    started,
                    ProviderError::ProviderCapability,
                ));
            }
        }
        if config.secret_ref.is_some() && request.credential.is_none() {
            return Err(self.fail(
                ctx,
                &request.model,
                started,
                ProviderError::ProviderAuthError,
            ));
        }
        let body = build_request_body(config, spec, &request)
            .map_err(|error| self.fail(ctx, &request.model, started, error))?;
        let bytes = serde_json::to_vec(&body)
            .map_err(|_| self.fail(ctx, &request.model, started, ProviderError::InternalError))?;
        let shape = RequestShape::from_body(
            &body,
            config.compat.reasoning_format,
            u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        );
        let headers = build_headers(request.credential.as_ref(), &config.base_url);
        let http_request = HttpRequest {
            method: "POST",
            url: endpoint_url(&config.base_url),
            headers,
            body: bytes,
        };
        let secret = request
            .credential
            .as_ref()
            .map(|credential| credential.expose());
        let policy = self.retry_override.as_ref().unwrap_or(&config.retry);
        let deadline =
            started + Duration::from_millis(config.timeouts.total_ms.min(ctx.limits.timeout_ms));
        let mut attempt_base = 0u32;
        let mut replay = 0u32;
        loop {
            let (mut response, local_attempt) = open_stream(
                self.transport.as_ref(),
                &http_request,
                config,
                ctx.cancel,
                self.diagnostics.as_ref(),
                &config.provider_id,
                &request.model,
                ctx.turn_id,
                secret,
                self.retry_override.as_ref(),
                self.limits_observer.as_deref(),
                Some(&shape),
                ctx.retries,
            )
            .await?;
            let status = response.status;
            let attempt = local_attempt.saturating_add(attempt_base);
            match self
                .stream_body(&mut response, sink, ctx, started, message_id)
                .await
            {
                Ok(streamed) => {
                    let should_replay = streamed.empty_stop
                        && replay_budget_allows(
                            streamed.emitted,
                            replay,
                            policy.stream_replays,
                            deadline,
                        );
                    let outcome = if should_replay {
                        DiagnosticOutcome::Failed {
                            code: rsia_protocol::ErrorCode::ProviderEmptyCompletion,
                        }
                    } else {
                        DiagnosticOutcome::Ok
                    };
                    self.record_outcome(
                        ctx,
                        &request.model,
                        started,
                        Some(status),
                        attempt,
                        outcome,
                        streamed.saw_done,
                        Some(streamed.completion.finish_reason.as_str().to_owned()),
                        streamed.parse_failures,
                        streamed.dropped,
                        None,
                        Some(&shape),
                    );
                    if should_replay {
                        attempt_base = attempt_base.saturating_add(local_attempt).saturating_add(1);
                        replay += 1;
                        record_replay(
                            ctx,
                            &config.provider_id,
                            &request.model,
                            Some(status),
                            rsia_protocol::ErrorCode::ProviderEmptyCompletion,
                        );
                        continue;
                    }
                    return Ok(streamed.completion);
                }
                Err(failure) => {
                    let outcome = failure
                        .error
                        .error_code()
                        .map_or(DiagnosticOutcome::Cancelled, |code| {
                            DiagnosticOutcome::Failed { code }
                        });
                    self.record_outcome(
                        ctx,
                        &request.model,
                        started,
                        Some(status),
                        attempt,
                        outcome,
                        failure.saw_done,
                        failure.finish_reason,
                        failure.parse_failures,
                        failure.dropped,
                        failure.excerpt.map(|excerpt| redact(&excerpt, secret)),
                        Some(&shape),
                    );
                    if replayable_stream_failure(&failure.error)
                        && replay_budget_allows(
                            failure.emitted,
                            replay,
                            policy.stream_replays,
                            deadline,
                        )
                    {
                        // The next round's diagnostics continue after the
                        // attempts this round spent: open_stream's own local
                        // index is zero-based, so add one past it.
                        attempt_base = attempt_base.saturating_add(local_attempt).saturating_add(1);
                        replay += 1;
                        if let Some(code) = failure.error.error_code() {
                            record_replay(
                                ctx,
                                &config.provider_id,
                                &request.model,
                                Some(status),
                                code,
                            );
                        }
                        continue;
                    }
                    return Err(failure.error);
                }
            }
        }
    }

    /// Drains one opened response into `sink`.
    ///
    /// The assembler is `Option` because `finish` consumes it; the evidence
    /// snapshot is taken before that move so a failed finish still reports
    /// what the stream had seen.
    async fn stream_body(
        &self,
        response: &mut crate::transport::HttpResponse,
        sink: &dyn DeltaSink,
        ctx: &CallCtx<'_>,
        started: Instant,
        message_id: MessageId,
    ) -> Result<StreamedCompletion, StreamFailure> {
        let config = &self.config;
        let mut assembler = Some(StreamAssembler::new(
            config.compat.clone(),
            ctx.limits.max_output_bytes,
            message_id,
        ));
        let mut saw_done = false;
        let total_ms = config.timeouts.total_ms.min(ctx.limits.timeout_ms);
        let total = started + Duration::from_millis(total_ms);
        let mut first_deadline =
            Instant::now() + Duration::from_millis(config.timeouts.first_event_ms.min(total_ms));
        first_deadline = first_deadline.min(total);
        let idle = Duration::from_millis(config.timeouts.idle_ms.min(total_ms));
        let grace = Duration::from_secs(5);
        let mut last_event = Instant::now();
        let mut first = true;
        let mut decoder = SseDecoder::new(MAX_EVENT_BYTES);

        loop {
            let current = assembler.as_ref().expect("assembler is present here");
            let mut deadline = if first {
                first_deadline
            } else {
                (last_event + idle).min(total)
            };
            if !first && current.saw_finish_reason() && !current.saw_tool_delta() {
                deadline = deadline.min(last_event + grace);
            }
            let next = tokio::select! {
                _ = ctx.cancel.cancelled() => {
                    return Err(Self::stream_failure(
                        ProviderError::Aborted,
                        assembler.as_ref(),
                        saw_done,
                    ));
                }
                result = tokio::time::timeout_at(deadline, response.body.next()) => result,
            };
            match next {
                Err(_) if current.saw_finish_reason() && !current.saw_tool_delta() => break,
                Err(_) => {
                    return Err(Self::stream_failure(
                        ProviderError::ProviderTimeout,
                        assembler.as_ref(),
                        saw_done,
                    ));
                }
                Ok(None) => break,
                Ok(Some(Err(_))) => {
                    return Err(Self::stream_failure(
                        ProviderError::StreamInterrupted,
                        assembler.as_ref(),
                        saw_done,
                    ));
                }
                Ok(Some(Ok(bytes))) => {
                    let events = match decoder.push(&bytes) {
                        Ok(events) => events,
                        Err(SseError::EventTooLarge) => {
                            return Err(Self::stream_failure(
                                ProviderError::DecodeError,
                                assembler.as_ref(),
                                saw_done,
                            ));
                        }
                    };
                    for event in events {
                        // Every event is activity, including a bare comment or an
                        // empty `data` field (spec 158 §8 item 3).
                        last_event = Instant::now();
                        first = false;
                        if event.data.is_empty() {
                            continue;
                        }
                        let ingested = assembler
                            .as_mut()
                            .expect("assembler is present here")
                            .ingest(&event.data);
                        let ingests = match ingested {
                            Ok(ingests) => ingests,
                            Err(error) => {
                                return Err(Self::stream_failure(
                                    error,
                                    assembler.as_ref(),
                                    saw_done,
                                ));
                            }
                        };
                        match ingests {
                            Ingest::Ignored => {}
                            Ingest::Done => {
                                saw_done = true;
                                let (parse_failures, finish_reason, excerpt) =
                                    Self::evidence(assembler.as_ref());
                                let emitted = assembler
                                    .as_ref()
                                    .is_some_and(StreamAssembler::has_emitted_content);
                                let empty_stop = assembler
                                    .as_ref()
                                    .is_some_and(StreamAssembler::is_empty_stop);
                                let dropped = assembler
                                    .as_ref()
                                    .map_or(0, StreamAssembler::dropped_tool_calls);
                                let completion = assembler
                                    .take()
                                    .expect("present")
                                    .finish(&config.provider_id, true)
                                    .map_err(|error| StreamFailure {
                                        error,
                                        saw_done,
                                        parse_failures,
                                        finish_reason,
                                        emitted,
                                        dropped,
                                        excerpt,
                                    })?;
                                return Ok(StreamedCompletion {
                                    completion,
                                    saw_done,
                                    parse_failures,
                                    dropped,
                                    emitted,
                                    empty_stop,
                                });
                            }
                            Ingest::Deltas(deltas) => {
                                for delta in deltas {
                                    let parse_failures = assembler
                                        .as_ref()
                                        .map_or(0, StreamAssembler::parse_failures);
                                    match push_delta(
                                        sink,
                                        &mut assembler,
                                        delta,
                                        &config.provider_id,
                                    ) {
                                        Ok(Some((completion, dropped))) => {
                                            return Ok(StreamedCompletion {
                                                completion,
                                                saw_done,
                                                parse_failures,
                                                dropped,
                                                emitted: true,
                                                empty_stop: false,
                                            });
                                        }
                                        Ok(None) => {}
                                        Err(error) => {
                                            return Err(Self::stream_failure(
                                                error,
                                                assembler.as_ref(),
                                                saw_done,
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let trailing = match decoder.finish() {
            Ok(events) => events,
            Err(_) => {
                return Err(Self::stream_failure(
                    ProviderError::DecodeError,
                    assembler.as_ref(),
                    saw_done,
                ));
            }
        };
        for event in trailing {
            if event.data.is_empty() {
                continue;
            }
            let ingested = assembler
                .as_mut()
                .expect("assembler is present here")
                .ingest(&event.data);
            let ingests = match ingested {
                Ok(ingests) => ingests,
                Err(error) => {
                    return Err(Self::stream_failure(error, assembler.as_ref(), saw_done));
                }
            };
            match ingests {
                Ingest::Ignored => {}
                Ingest::Done => saw_done = true,
                Ingest::Deltas(deltas) => {
                    for delta in deltas {
                        let parse_failures = assembler
                            .as_ref()
                            .map_or(0, StreamAssembler::parse_failures);
                        match push_delta(sink, &mut assembler, delta, &config.provider_id) {
                            Ok(Some((completion, dropped))) => {
                                return Ok(StreamedCompletion {
                                    completion,
                                    saw_done,
                                    parse_failures,
                                    dropped,
                                    emitted: true,
                                    empty_stop: false,
                                });
                            }
                            Ok(None) => {}
                            Err(error) => {
                                return Err(Self::stream_failure(
                                    error,
                                    assembler.as_ref(),
                                    saw_done,
                                ));
                            }
                        }
                    }
                }
            }
        }
        let (parse_failures, finish_reason, excerpt) = Self::evidence(assembler.as_ref());
        let emitted = assembler
            .as_ref()
            .is_some_and(StreamAssembler::has_emitted_content);
        let empty_stop = assembler
            .as_ref()
            .is_some_and(StreamAssembler::is_empty_stop);
        let dropped = assembler
            .as_ref()
            .map_or(0, StreamAssembler::dropped_tool_calls);
        let completion = assembler
            .take()
            .expect("present")
            .finish(&config.provider_id, saw_done)
            .map_err(|error| StreamFailure {
                error,
                saw_done,
                parse_failures,
                finish_reason,
                emitted,
                dropped,
                excerpt,
            })?;
        Ok(StreamedCompletion {
            completion,
            saw_done,
            parse_failures,
            dropped,
            emitted,
            empty_stop,
        })
    }

    fn stream_failure(
        error: ProviderError,
        assembler: Option<&StreamAssembler>,
        saw_done: bool,
    ) -> StreamFailure {
        let (parse_failures, finish_reason, excerpt) = Self::evidence(assembler);
        let dropped = assembler.map_or(0, StreamAssembler::dropped_tool_calls);
        StreamFailure {
            error,
            saw_done,
            parse_failures,
            finish_reason,
            emitted: assembler.is_some_and(StreamAssembler::has_emitted_content),
            dropped,
            excerpt,
        }
    }

    /// The evidence a stream has accumulated at the moment it ends.
    fn evidence(assembler: Option<&StreamAssembler>) -> (u32, Option<String>, Option<String>) {
        assembler.map_or((0, None, None), |assembler| {
            (
                assembler.parse_failures(),
                assembler.finish_reason().map(str::to_owned),
                assembler.last_relevant_frame().map(str::to_owned),
            )
        })
    }

    /// Records one local contract failure, then returns it unchanged.
    fn fail(
        &self,
        ctx: &CallCtx<'_>,
        model: &str,
        started: Instant,
        error: ProviderError,
    ) -> ProviderError {
        self.record_outcome(
            ctx,
            model,
            started,
            None,
            0,
            DiagnosticOutcome::Failed {
                code: error
                    .error_code()
                    .expect("a local contract failure is never Aborted"),
            },
            false,
            None,
            0,
            0,
            None,
            None,
        );
        error
    }

    #[allow(clippy::too_many_arguments)]
    fn record_outcome(
        &self,
        ctx: &CallCtx<'_>,
        model: &str,
        started: Instant,
        status: Option<u16>,
        attempt: u32,
        outcome: DiagnosticOutcome,
        saw_done: bool,
        finish_reason: Option<String>,
        parse_failures: u32,
        dropped: u32,
        body_excerpt: Option<String>,
        request_shape: Option<&RequestShape>,
    ) {
        self.diagnostics.record(DiagnosticEvent {
            provider_id: self.config.provider_id.clone(),
            model: model.to_string(),
            status,
            attempt,
            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            body_excerpt,
            parse_failures,
            dropped_tool_calls: dropped,
            finish_reason,
            turn_id: ctx.turn_id,
            outcome,
            saw_done,
            request_shape: request_shape.cloned(),
        });
    }
}

/// One streamed completion plus the evidence its diagnostic needs.
struct StreamedCompletion {
    completion: Completion,
    saw_done: bool,
    parse_failures: u32,
    /// How many malformed tool calls assembly dropped.
    dropped: u32,
    emitted: bool,
    empty_stop: bool,
}

/// The evidence a failed stream attempt leaves behind.
struct StreamFailure {
    error: ProviderError,
    saw_done: bool,
    parse_failures: u32,
    finish_reason: Option<String>,
    emitted: bool,
    /// How many malformed tool calls assembly dropped.
    dropped: u32,
    /// The most recent failure-relevant frame, truncated but not yet redacted.
    excerpt: Option<String>,
}

fn replay_budget_allows(emitted: bool, replay: u32, budget: u32, deadline: Instant) -> bool {
    !emitted && replay < budget && Instant::now() < deadline
}

fn record_replay(
    ctx: &CallCtx<'_>,
    provider_id: &str,
    model: &str,
    status: Option<u16>,
    code: rsia_protocol::ErrorCode,
) {
    if let Some(recorder) = ctx.retries {
        recorder.scheduled(&RetryFailure {
            provider_id,
            model,
            code,
            status,
        });
    }
}

fn push_delta(
    sink: &dyn DeltaSink,
    assembler: &mut Option<StreamAssembler>,
    delta: Delta,
    provider_id: &str,
) -> Result<Option<(Completion, u32)>, ProviderError> {
    let result = match delta {
        Delta::Text(text) => sink.text(&text),
        Delta::Reasoning(text) => sink.reasoning(&text),
        Delta::ToolCall(call) => sink.tool_call(&call),
    };
    match result {
        Ok(()) => Ok(None),
        Err(SinkClosed::Closed) => {
            // Read the count before `take` hands the assembler to
            // `finish_cancelled`; afterwards nothing can see it.
            let dropped = assembler
                .as_ref()
                .map_or(0, StreamAssembler::dropped_tool_calls);
            let completion = assembler
                .take()
                .expect("present")
                .finish_cancelled(provider_id);
            Ok(Some((completion, dropped)))
        }
        Err(_) => Err(ProviderError::Aborted),
    }
}

impl Provider for OpenAiCompatibleProvider {
    fn id(&self) -> ProviderId {
        ProviderId::new(self.config.provider_id.clone())
            .expect("semantic validation guarantees a non-empty provider id")
    }

    fn complete<'a>(
        &'a self,
        request: CompletionRequest,
        sink: &'a dyn DeltaSink,
        ctx: &'a CallCtx<'_>,
    ) -> SeamFuture<'a, Result<Completion, ProviderError>> {
        Box::pin(self.run(request, sink, ctx))
    }
}
