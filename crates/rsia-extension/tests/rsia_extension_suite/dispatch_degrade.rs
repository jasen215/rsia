//! Host dispatch: synchronous route resolution, panic isolation, degrade, and
//! visibility after disposal.

use crate::support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rsia_extension::{
    AuditKind, CallCtx, CancelToken, Completion, CompletionRequest, DEGRADE_AFTER_PANICS,
    DeltaSink, FinishReason, Limits, Provider, ProviderError, ProviderId, Registration,
    RegistrationHost, RegistrationKind, Sandbox, SandboxEnforcement, SandboxError, SandboxOutput,
    SandboxRequest, SeamFuture, SinkClosed, ToolCall, ToolCallDelta, ToolError, ToolId,
    ToolProvider, ToolQuery, ToolResult, ToolSource, ToolSpec, Usage,
};
use rsia_protocol::ToolCallId;
use rsia_protocol::{
    ContentBlock, MessageId, MessageRole, MessageSource, SessionMessage, Timestamp,
};
use support::block_on;

/// A sink that accepts everything and records nothing.
struct NullSink;

impl DeltaSink for NullSink {
    fn text(&self, _delta: &str) -> Result<(), SinkClosed> {
        Ok(())
    }

    fn reasoning(&self, _delta: &str) -> Result<(), SinkClosed> {
        Ok(())
    }

    fn tool_call(&self, _delta: &ToolCallDelta) -> Result<(), SinkClosed> {
        Ok(())
    }
}

fn tool_id(value: &str) -> ToolId {
    ToolId::new(value).expect("non-empty tool id")
}

fn spec(id: &str) -> ToolSpec {
    ToolSpec::new(
        tool_id(id),
        format!("name_{id}"),
        format!("tool {id}"),
        serde_json::json!({"type": "object"}),
        ToolSource::Builtin,
    )
}

fn request() -> CompletionRequest {
    CompletionRequest::new("test-model", Vec::new(), Vec::new(), 64)
}

fn assistant_message(text: &str) -> SessionMessage {
    SessionMessage::new(
        MessageId::new(),
        MessageRole::Assistant,
        vec![ContentBlock::Text {
            text: text.to_owned(),
        }],
        MessageSource {
            producer: "fake".to_owned(),
            form: None,
        },
        None,
        false,
        Timestamp(0),
    )
    .expect("assistant message without a tool call id is legal")
}

fn call(tool: &str) -> ToolCall {
    ToolCall::new(ToolCallId::new(), tool_id(tool), serde_json::json!({}))
}

/// Registers `provider` and returns the handle the caller must keep alive.
fn register(
    host: &RegistrationHost,
    source: &str,
    provider: Arc<dyn ToolProvider>,
) -> Registration {
    host.register_tool_provider(source, provider)
        .expect("registration succeeds")
}

/// A tool that panics on its first `limit` invocations and succeeds afterwards.
struct FlakyTool {
    tool: &'static str,
    panics: usize,
    calls: AtomicUsize,
}

impl FlakyTool {
    fn new(tool: &'static str, panics: usize) -> Self {
        Self {
            tool,
            panics,
            calls: AtomicUsize::new(0),
        }
    }
}

impl ToolProvider for FlakyTool {
    fn list(&self, _query: &ToolQuery) -> Vec<ToolSpec> {
        vec![spec(self.tool)]
    }

    fn invoke(
        &self,
        call: ToolCall,
        _ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<ToolResult, ToolError>> {
        if self.calls.fetch_add(1, Ordering::SeqCst) < self.panics {
            panic!("flaky tool panicked");
        }
        Box::pin(async move { Ok(ToolResult::new(call.id, "ok", false)) })
    }
}

/// A tool provider that panics on every invocation.
struct AlwaysPanickingTool;

impl ToolProvider for AlwaysPanickingTool {
    fn list(&self, _query: &ToolQuery) -> Vec<ToolSpec> {
        vec![spec("boom")]
    }

    fn invoke(
        &self,
        _call: ToolCall,
        _ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<ToolResult, ToolError>> {
        panic!("always panicking tool panicked");
    }
}

/// A provider that returns one fixed completion.
struct FixedProvider {
    id: ProviderId,
    completions: Arc<AtomicUsize>,
}

impl FixedProvider {
    fn new(id: ProviderId) -> Self {
        Self {
            id,
            completions: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn completions(&self) -> usize {
        self.completions.load(Ordering::SeqCst)
    }
}

impl Provider for FixedProvider {
    fn id(&self) -> ProviderId {
        self.id.clone()
    }

    fn complete<'a>(
        &'a self,
        _req: CompletionRequest,
        _sink: &'a dyn DeltaSink,
        _ctx: &'a CallCtx<'_>,
    ) -> SeamFuture<'a, Result<Completion, ProviderError>> {
        self.completions.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            Ok(Completion::new(
                assistant_message("ok"),
                Usage::default(),
                FinishReason::Stop,
            ))
        })
    }
}

/// A provider whose completion panics on every poll.
struct AlwaysPanickingProvider {
    id: ProviderId,
}

impl AlwaysPanickingProvider {
    fn new(id: ProviderId) -> Self {
        Self { id }
    }
}

impl Provider for AlwaysPanickingProvider {
    fn id(&self) -> ProviderId {
        self.id.clone()
    }

    fn complete<'a>(
        &'a self,
        _req: CompletionRequest,
        _sink: &'a dyn DeltaSink,
        _ctx: &'a CallCtx<'_>,
    ) -> SeamFuture<'a, Result<Completion, ProviderError>> {
        // The panic happens during the first poll of the returned future, not
        // while the future is built, so the guarded poll is what catches it.
        Box::pin(async move { panic!("always panicking provider panicked") })
    }
}

/// A sandbox that reports a fixed exit status.
struct EchoSandbox;

impl Sandbox for EchoSandbox {
    fn execute(
        &self,
        req: SandboxRequest,
        _ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<SandboxOutput, SandboxError>> {
        Box::pin(async move {
            Ok(SandboxOutput::new(
                0,
                req.argv.join(" ").into_bytes(),
                Vec::new(),
            ))
        })
    }

    fn enforcement(&self) -> SandboxEnforcement {
        SandboxEnforcement::Partial
    }
}

/// A sandbox whose execution panics on every poll.
struct AlwaysPanickingSandbox;

impl Sandbox for AlwaysPanickingSandbox {
    fn execute(
        &self,
        _req: SandboxRequest,
        _ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<SandboxOutput, SandboxError>> {
        Box::pin(async move { panic!("always panicking sandbox panicked") })
    }

    fn enforcement(&self) -> SandboxEnforcement {
        SandboxEnforcement::Partial
    }
}

fn limits() -> Limits {
    Limits::new(30_000, 64 * 1024)
}

#[test]
fn a_panicking_tool_is_internal_error_and_the_next_call_works() {
    let host = RegistrationHost::new(1);
    let registration = register(&host, "flaky", Arc::new(FlakyTool::new("flaky", 1)));

    let limits = limits();
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);

    let first = block_on(host.invoke_tool(call("flaky"), &ctx));
    assert_eq!(
        first.err(),
        Some(ToolError::InternalError),
        "a caught panic is an internal error, not a leaked payload"
    );

    let second = block_on(host.invoke_tool(call("flaky"), &ctx)).expect("the next call succeeds");
    assert_eq!(second.output, "ok");
    assert!(host.is_visible(registration.id()));
    assert!(
        host.drain_audit()
            .iter()
            .all(|record| record.kind != AuditKind::Degraded)
    );
}

#[test]
fn three_panics_degrade_the_registration_without_unregistering_it() {
    let host = RegistrationHost::new(1);
    let registration = register(&host, "boom", Arc::new(AlwaysPanickingTool));

    let limits = limits();
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);

    for panic_number in 1..=DEGRADE_AFTER_PANICS {
        let outcome = block_on(host.invoke_tool(call("boom"), &ctx));
        assert_eq!(
            outcome.err(),
            Some(ToolError::InternalError),
            "panic {panic_number} is still an internal error"
        );
    }

    assert!(
        host.is_registered(registration.id()),
        "degrade is not removal"
    );
    assert!(!host.is_visible(registration.id()));
    assert!(
        host.tools(&ToolQuery::registration()).is_empty(),
        "a degraded tool is hidden from the tool list"
    );

    let after = block_on(host.invoke_tool(call("boom"), &ctx));
    assert_eq!(after.err(), Some(ToolError::Degraded));

    let audit = host.drain_audit();
    assert_eq!(
        audit
            .iter()
            .filter(|record| record.kind == AuditKind::Degraded)
            .count(),
        1,
        "exactly one degrade announcement"
    );
    assert!(
        audit
            .iter()
            .all(|record| record.kind != AuditKind::Unregistered),
        "the entry stays registered"
    );
}

#[test]
fn tool_order_is_registration_order_independent() {
    let forward = RegistrationHost::new(1);
    let _first = register(&forward, "beta", Arc::new(FlakyTool::new("b", 0)));
    let _second = register(&forward, "alpha", Arc::new(FlakyTool::new("a", 0)));

    let backward = RegistrationHost::new(1);
    let _second = register(&backward, "alpha", Arc::new(FlakyTool::new("a", 0)));
    let _first = register(&backward, "beta", Arc::new(FlakyTool::new("b", 0)));

    let forward_json = serde_json::to_string(&forward.tools(&ToolQuery::registration()))
        .expect("tool specs serialize");
    let backward_json = serde_json::to_string(&backward.tools(&ToolQuery::registration()))
        .expect("tool specs serialize");
    assert_eq!(forward_json, backward_json);
}

#[test]
fn three_panics_degrade_a_provider_to_internal_error() {
    let host = RegistrationHost::new(1);
    let id = ProviderId::new("broken").expect("non-empty provider id");
    let registration = host
        .register_provider(Arc::new(AlwaysPanickingProvider::new(id.clone())))
        .expect("provider registration succeeds");

    let limits = limits();
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let sink = NullSink;

    for panic_number in 1..=DEGRADE_AFTER_PANICS {
        assert_eq!(
            block_on(host.complete(&id, request(), &sink, &ctx)).err(),
            Some(ProviderError::InternalError),
            "panic {panic_number} is an internal error"
        );
    }

    assert!(
        host.is_registered(registration.id()),
        "degrade is not removal"
    );
    assert!(!host.is_visible(registration.id()));
    assert_eq!(
        host.provider(&id).err(),
        Some(ProviderError::InternalError),
        "a degraded provider exists but cannot be resolved for use"
    );

    let audit = host.drain_audit();
    let degraded: Vec<_> = audit
        .iter()
        .filter(|record| record.kind == AuditKind::Degraded)
        .collect();
    assert_eq!(degraded.len(), 1, "exactly one degrade announcement");
    assert_eq!(degraded[0].registration_id, registration.id());
    assert_eq!(degraded[0].object_kind, RegistrationKind::Provider);

    assert_eq!(
        block_on(host.complete(&id, request(), &sink, &ctx)).err(),
        Some(ProviderError::InternalError)
    );
}

#[test]
fn three_panics_degrade_a_sandbox_to_internal_error() {
    let host = RegistrationHost::new(1);
    let registration = host
        .register_sandbox("broken", Arc::new(AlwaysPanickingSandbox))
        .expect("sandbox registration succeeds");

    let limits = limits();
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let request = SandboxRequest::new(vec!["false".to_owned()], "/tmp");

    for panic_number in 1..=DEGRADE_AFTER_PANICS {
        assert_eq!(
            block_on(host.execute(request.clone(), &ctx)).err(),
            Some(SandboxError::InternalError),
            "panic {panic_number} is an internal error"
        );
    }

    assert!(
        host.is_registered(registration.id()),
        "degrade is not removal"
    );
    assert!(!host.is_visible(registration.id()));
    assert_eq!(
        host.sandbox().err(),
        Some(SandboxError::InternalError),
        "a degraded sandbox exists but cannot be resolved for use"
    );

    let audit = host.drain_audit();
    let degraded: Vec<_> = audit
        .iter()
        .filter(|record| record.kind == AuditKind::Degraded)
        .collect();
    assert_eq!(degraded.len(), 1, "exactly one degrade announcement");
    assert_eq!(degraded[0].registration_id, registration.id());
    assert_eq!(degraded[0].object_kind, RegistrationKind::Sandbox);

    assert_eq!(
        block_on(host.execute(request, &ctx)).err(),
        Some(SandboxError::InternalError)
    );
}

#[test]
fn disposed_provider_is_unavailable_but_a_cloned_arc_still_completes() {
    let host = RegistrationHost::new(1);
    let id = ProviderId::new("fixed").expect("non-empty provider id");
    let provider = Arc::new(FixedProvider::new(id.clone()));
    let as_trait: Arc<dyn Provider> = provider.clone();
    let registration = host
        .register_provider(as_trait)
        .expect("provider registration succeeds");

    let limits = limits();
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let sink = NullSink;

    let before = block_on(host.complete(&id, request(), &sink, &ctx));
    assert!(before.is_ok(), "a registered provider completes");
    let held = host.provider(&id).expect("a registered provider resolves");
    assert_eq!(provider.completions(), 1);

    registration.dispose().expect("dispose succeeds");

    assert_eq!(
        host.provider(&id).err(),
        Some(ProviderError::ProviderUnavailable)
    );
    assert_eq!(
        block_on(host.complete(&id, request(), &sink, &ctx)).err(),
        Some(ProviderError::ProviderUnavailable)
    );

    let in_flight = block_on(held.complete(request(), &sink, &ctx));
    assert!(in_flight.is_ok(), "the cloned arc completes after dispose");
    assert_eq!(provider.completions(), 2);
}

#[test]
fn missing_and_registered_sandbox_routes_report_their_own_errors() {
    let host = RegistrationHost::new(1);
    let limits = limits();
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);

    assert_eq!(
        block_on(host.invoke_tool(call("absent"), &ctx)).err(),
        Some(ToolError::ToolNotFound)
    );

    let request = SandboxRequest::new(vec!["echo".to_owned(), "hi".to_owned()], "/tmp");
    assert_eq!(
        block_on(host.execute(request.clone(), &ctx)).err(),
        Some(SandboxError::SandboxUnavailable)
    );

    let registration = host
        .register_sandbox("builtin", Arc::new(EchoSandbox))
        .expect("sandbox registration succeeds");
    let output = block_on(host.execute(request.clone(), &ctx)).expect("the sandbox executes");
    assert_eq!(output.status, 0);
    assert_eq!(output.stdout, b"echo hi");

    registration.dispose().expect("dispose succeeds");
    assert_eq!(
        block_on(host.execute(request, &ctx)).err(),
        Some(SandboxError::SandboxUnavailable)
    );
}
