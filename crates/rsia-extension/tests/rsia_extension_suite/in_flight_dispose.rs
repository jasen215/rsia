//! In-flight disposal (AC-7): a call that already resolved its route keeps the
//! provider alive and finishes naturally, while calls started after disposal
//! fail with `ToolNotFound`.

use crate::support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rsia_extension::{
    AuditKind, CallCtx, CancelToken, Limits, Registration, RegistrationHost, SeamFuture, ToolCall,
    ToolError, ToolId, ToolProvider, ToolQuery, ToolResult, ToolSource, ToolSpec,
};
use rsia_protocol::ToolCallId;
use support::block_on;

/// Releases the in-flight call if the test exits early, so a failed assertion
/// cannot leave the worker spinning until the harness is torn down.
struct ReleaseOnDrop(Arc<AtomicBool>);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// A tool whose invocation stays in flight until `release` is set.
struct BlockingTool {
    release: Arc<AtomicBool>,
    started: Arc<AtomicBool>,
}

impl BlockingTool {
    fn new() -> (Self, Arc<AtomicBool>, Arc<AtomicBool>) {
        let release = Arc::new(AtomicBool::new(false));
        let started = Arc::new(AtomicBool::new(false));
        (
            Self {
                release: Arc::clone(&release),
                started: Arc::clone(&started),
            },
            release,
            started,
        )
    }
}

impl ToolProvider for BlockingTool {
    fn list(&self, _query: &ToolQuery) -> Vec<ToolSpec> {
        vec![spec("slow")]
    }

    fn invoke(
        &self,
        call: ToolCall,
        _ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<ToolResult, ToolError>> {
        let release = Arc::clone(&self.release);
        let started = Arc::clone(&self.started);
        Box::pin(async move {
            started.store(true, Ordering::Release);
            while !release.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            Ok(ToolResult::new(call.id, "released", false))
        })
    }
}

fn spec(id: &str) -> ToolSpec {
    let tool_id = ToolId::new(id).expect("non-empty tool id");
    ToolSpec::new(
        tool_id,
        format!("name_{id}"),
        format!("tool {id}"),
        serde_json::json!({"type": "object"}),
        ToolSource::Builtin,
    )
}

fn call(tool: &str) -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        ToolId::new(tool).expect("non-empty tool id"),
        serde_json::json!({}),
    )
}

fn register(host: &RegistrationHost) -> (Registration, Arc<AtomicBool>, Arc<AtomicBool>) {
    let (provider, release, started) = BlockingTool::new();
    let registration = host
        .register_tool_provider("test", Arc::new(provider))
        .expect("registration succeeds");
    (registration, release, started)
}

#[test]
fn dispose_during_a_call_keeps_the_in_flight_call_and_fails_new_ones() {
    let host = RegistrationHost::new(1);
    let (registration, release, started) = register(&host);
    // The guard owns a second handle to the same flag; it is dropped last.
    let _guard = ReleaseOnDrop(Arc::clone(&release));

    // The worker owns its context, so nothing borrows the main thread's stack.
    let worker_host = host.clone();
    let worker = std::thread::spawn(move || {
        let limits = Limits::new(5_000, 4 * 1024);
        let cancel = CancelToken::new();
        let ctx = CallCtx::new(None, None, &limits, &cancel);
        let call = call("slow");
        let call_id = call.id;
        (call_id, block_on(worker_host.invoke_tool(call, &ctx)))
    });

    // Wait for the invocation to start rather than guess with a sleep: once the
    // provider is polling, the route `Arc` has already been resolved.
    let deadline = Instant::now() + Duration::from_secs(1);
    while !started.load(Ordering::Acquire) {
        assert!(
            Instant::now() < deadline,
            "the worker never started the invocation"
        );
        std::thread::sleep(Duration::from_millis(1));
    }

    // Disposing removes the entry and audits `Unregistered`.
    registration.dispose().expect("dispose succeeds");

    // A call started after disposal cannot resolve the route.
    let limits = Limits::new(5_000, 4 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let late = block_on(host.invoke_tool(call("slow"), &ctx));

    release.store(true, Ordering::Release);

    assert_eq!(
        late.err(),
        Some(ToolError::ToolNotFound),
        "a call after disposal has no route"
    );

    let (call_id, in_flight) = worker.join().expect("the worker does not panic");
    let result = in_flight.expect("the in-flight call completes naturally");
    assert_eq!(result.tool_call_id, call_id, "the result answers the call");
    assert_eq!(result.output, "released");
    assert!(!result.is_error);

    let audit = host.drain_audit();
    assert_eq!(
        audit
            .iter()
            .filter(|record| record.kind == AuditKind::Unregistered)
            .count(),
        1,
        "disposal is audited exactly once"
    );
    assert!(
        !audit
            .iter()
            .any(|record| record.kind == AuditKind::DisposeFailed),
        "a clean disposal reports no failure"
    );
}

#[test]
fn a_future_returned_before_dispose_outlives_the_registration() {
    // The discriminator for eager route resolution: the future is created but
    // never polled before disposal. Only an `invoke_tool` that resolves and
    // clones the provider `Arc` synchronously can still complete after the
    // entry is gone; a lazy resolution would resolve inside the first poll and
    // fail with `ToolNotFound`.
    let host = RegistrationHost::new(1);
    let (registration, release, _started) = register(&host);

    let limits = Limits::new(5_000, 4 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);

    let request = call("slow");
    let call_id = request.id;
    let future = host.invoke_tool(request, &ctx);

    registration.dispose().expect("dispose succeeds");

    // The provider was already cloned out of the entry, so releasing the call
    // now completes it; nothing else can resolve the disposed route.
    release.store(true, Ordering::Release);
    let result = block_on(future).expect("the resolved route completes after disposal");
    assert_eq!(result.tool_call_id, call_id, "the result answers the call");
    assert_eq!(result.output, "released");
    assert!(!result.is_error);

    let late = block_on(host.invoke_tool(call("slow"), &ctx));
    assert_eq!(
        late.err(),
        Some(ToolError::ToolNotFound),
        "a call started after disposal has no route"
    );
}
