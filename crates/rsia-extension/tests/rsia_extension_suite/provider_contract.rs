//! Provider payloads, `DeltaSink`, and `Provider`: dispatch through a trait
//! object, delta streaming, cancellation, and the credential boundary.

use crate::support;

use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use rsia_extension::{
    CallCtx, CancelToken, Completion, CompletionRequest, CredentialHandle, DeltaSink, FinishReason,
    Limits, Provider, ProviderError, ProviderId, SeamFuture, SinkClosed, ToolCallDelta, ToolId,
    ToolSource, ToolSpec, Usage,
};
use rsia_protocol::{
    ContentBlock, MessageId, MessageRole, MessageSource, SessionMessage, Timestamp,
};
use support::block_on;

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

fn provider_id(name: &str) -> ProviderId {
    ProviderId::new(name).expect("non-empty provider id")
}

/// `Usage` is `#[non_exhaustive]`, so it is built field by field from the
/// default outside the crate.
fn usage(input_tokens: u64, output_tokens: u64) -> Usage {
    let mut usage = Usage::default();
    usage.input_tokens = input_tokens;
    usage.output_tokens = output_tokens;
    usage
}

fn request() -> CompletionRequest {
    CompletionRequest::new("test-model", vec![assistant_message("hi")], vec![], 1024)
}

fn ctx<'a>(limits: &'a Limits, cancel: &'a CancelToken) -> CallCtx<'a> {
    CallCtx::new(None, None, limits, cancel)
}

/// Pins the trait supertraits: the kernel stores providers and sinks behind
/// trait objects and shares them across tasks.
fn assert_send_sync<T: Send + Sync + ?Sized>(_value: &T) {}

/// The sink-closed mapping the seam pins (spec p22 change log, Task 13):
/// `Cancelled` aborts, `Closed` ends the stream with `FinishReason::Cancelled`.
fn finish_on_closed(reason: SinkClosed) -> Result<Completion, ProviderError> {
    match reason {
        SinkClosed::Closed => Ok(Completion::new(
            assistant_message("partial"),
            Usage::default(),
            FinishReason::Cancelled,
        )),
        // `SinkClosed::Cancelled` and any future terminal state abort.
        _ => Err(ProviderError::Aborted),
    }
}

/// Returns one fixed completion and touches nothing else.
struct FixedProvider;

impl Provider for FixedProvider {
    fn id(&self) -> ProviderId {
        provider_id("fixed")
    }

    fn complete<'a>(
        &'a self,
        _req: CompletionRequest,
        _sink: &'a dyn DeltaSink,
        _ctx: &'a CallCtx<'_>,
    ) -> SeamFuture<'a, Result<Completion, ProviderError>> {
        Box::pin(async move {
            Ok(Completion::new(
                assistant_message("ok"),
                usage(3, 4),
                FinishReason::Stop,
            ))
        })
    }
}

/// One recorded sink item.
#[derive(Debug, Clone, PartialEq)]
enum Recorded {
    Text(String),
    Reasoning(String),
    ToolCall(ToolCallDelta),
}

/// A sink that records what it receives and, when a closure is configured,
/// starts returning that `SinkClosed` once enough items are stored.
#[derive(Default)]
struct RecordingSink {
    items: Mutex<Vec<Recorded>>,
    closes_after: Option<(usize, SinkClosed)>,
}

impl RecordingSink {
    fn recording() -> Self {
        Self::default()
    }

    fn closing_with(limit: usize, reason: SinkClosed) -> Self {
        Self {
            items: Mutex::new(Vec::new()),
            closes_after: Some((limit, reason)),
        }
    }

    fn closing_after(limit: usize) -> Self {
        Self::closing_with(limit, SinkClosed::Closed)
    }

    fn items(&self) -> Vec<Recorded> {
        self.items.lock().unwrap().clone()
    }

    fn push(&self, item: Recorded) -> Result<(), SinkClosed> {
        let mut items = self.items.lock().unwrap();
        if let Some((limit, reason)) = self.closes_after
            && items.len() >= limit
        {
            return Err(reason);
        }
        items.push(item);
        Ok(())
    }
}

impl DeltaSink for RecordingSink {
    fn text(&self, delta: &str) -> Result<(), SinkClosed> {
        self.push(Recorded::Text(delta.to_owned()))
    }

    fn reasoning(&self, delta: &str) -> Result<(), SinkClosed> {
        self.push(Recorded::Reasoning(delta.to_owned()))
    }

    fn tool_call(&self, delta: &ToolCallDelta) -> Result<(), SinkClosed> {
        self.push(Recorded::ToolCall(delta.clone()))
    }
}

/// Pushes two text deltas and one tool-call delta, and stops as soon as the
/// sink reports it is closed (spec p22 §4.4).
struct StreamingProvider;

impl Provider for StreamingProvider {
    fn id(&self) -> ProviderId {
        provider_id("streaming")
    }

    fn complete<'a>(
        &'a self,
        _req: CompletionRequest,
        sink: &'a dyn DeltaSink,
        _ctx: &'a CallCtx<'_>,
    ) -> SeamFuture<'a, Result<Completion, ProviderError>> {
        Box::pin(async move {
            for delta in ["Hel", "lo"] {
                if let Err(reason) = sink.text(delta) {
                    return finish_on_closed(reason);
                }
            }
            let call = ToolCallDelta {
                index: 0,
                id: Some("call_1".to_owned()),
                name: Some("fs_read".to_owned()),
                arguments_delta: r#"{"path":"a"}"#.to_owned(),
            };
            if let Err(reason) = sink.tool_call(&call) {
                return finish_on_closed(reason);
            }
            Ok(Completion::new(
                assistant_message("Hello"),
                usage(1, 2),
                FinishReason::ToolCalls,
            ))
        })
    }
}

/// A future that returns `Pending` once (waking its task) and then `Ready`.
///
/// A provider that awaits it must be able to hold the borrowed sink across a
/// suspend point, which is what proves streaming instead of a synchronous
/// burst before the future is returned.
struct YieldOnce {
    yielded: bool,
}

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.yielded {
            return Poll::Ready(());
        }
        self.yielded = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// Pushes one delta, suspends once, then pushes another delta and finishes.
struct YieldingProvider;

impl Provider for YieldingProvider {
    fn id(&self) -> ProviderId {
        provider_id("yielding")
    }

    fn complete<'a>(
        &'a self,
        _req: CompletionRequest,
        sink: &'a dyn DeltaSink,
        _ctx: &'a CallCtx<'_>,
    ) -> SeamFuture<'a, Result<Completion, ProviderError>> {
        Box::pin(async move {
            if let Err(reason) = sink.text("before-await") {
                return finish_on_closed(reason);
            }
            YieldOnce { yielded: false }.await;
            if let Err(reason) = sink.text("after-await") {
                return finish_on_closed(reason);
            }
            Ok(Completion::new(
                assistant_message("streamed"),
                usage(2, 2),
                FinishReason::Stop,
            ))
        })
    }
}

/// Waits for cancellation while a stalled future would otherwise never
/// complete, so the abort comes from the token and not from the work.
struct CancelAwareProvider;

impl Provider for CancelAwareProvider {
    fn id(&self) -> ProviderId {
        provider_id("cancel-aware")
    }

    fn complete<'a>(
        &'a self,
        _req: CompletionRequest,
        _sink: &'a dyn DeltaSink,
        ctx: &'a CallCtx<'_>,
    ) -> SeamFuture<'a, Result<Completion, ProviderError>> {
        // The seam ties `SeamFuture` to the borrowed inputs, so the future may
        // borrow `ctx`; cloning the token still keeps it self-contained.
        let cancel = ctx.cancel.clone();
        Box::pin(async move {
            let mut cancelled = Box::pin(cancel.cancelled());
            let mut stalled = Box::pin(std::future::pending::<()>());
            std::future::poll_fn(move |cx| {
                if cancelled.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(ProviderError::Aborted));
                }
                let _ = stalled.as_mut().poll(cx);
                Poll::Pending
            })
            .await
        })
    }
}

#[test]
fn boxed_provider_returns_a_fixed_completion() {
    let provider: Box<dyn Provider> = Box::new(FixedProvider);
    assert_send_sync(&*provider);
    assert_eq!(provider.id(), provider_id("fixed"));

    let sink = RecordingSink::recording();
    assert_send_sync(&sink);
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = ctx(&limits, &cancel);

    let completion = block_on(provider.complete(request(), &sink, &ctx)).unwrap();
    assert_eq!(completion.finish_reason, FinishReason::Stop);
    assert_eq!(completion.usage, usage(3, 4));
    // `MessageId::new` mints a fresh id per call, so compare the shape.
    assert_eq!(completion.message.role, MessageRole::Assistant);
    assert_eq!(
        completion.message.content,
        vec![ContentBlock::Text {
            text: "ok".to_owned()
        }]
    );
    assert_eq!(completion.message.source.producer, "fake");
    assert!(sink.items().is_empty(), "a fixed provider writes no deltas");
}

#[test]
fn streaming_provider_pushes_text_and_tool_call_deltas_in_order() {
    let sink = RecordingSink::recording();
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = ctx(&limits, &cancel);

    let completion = block_on(StreamingProvider.complete(request(), &sink, &ctx)).unwrap();
    assert_eq!(completion.finish_reason, FinishReason::ToolCalls);

    assert_eq!(
        sink.items(),
        vec![
            Recorded::Text("Hel".to_owned()),
            Recorded::Text("lo".to_owned()),
            Recorded::ToolCall(ToolCallDelta {
                index: 0,
                id: Some("call_1".to_owned()),
                name: Some("fs_read".to_owned()),
                arguments_delta: r#"{"path":"a"}"#.to_owned(),
            }),
        ]
    );
}

#[test]
fn a_provider_streams_across_a_suspend_point() {
    let sink = RecordingSink::recording();
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = ctx(&limits, &cancel);

    let mut future = YieldingProvider.complete(request(), &sink, &ctx);

    // The first poll reaches the await and suspends there.
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(
        future.as_mut().poll(&mut cx).is_pending(),
        "the provider must suspend at the await"
    );
    assert_eq!(
        sink.items(),
        vec![Recorded::Text("before-await".to_owned())],
        "the delta after the await must not be pushed before it"
    );

    let completion = block_on(future).unwrap();
    assert_eq!(completion.finish_reason, FinishReason::Stop);
    assert_eq!(
        sink.items(),
        vec![
            Recorded::Text("before-await".to_owned()),
            Recorded::Text("after-await".to_owned()),
        ],
        "the delta pushed after the await must reach the sink"
    );
}

#[test]
fn a_closed_sink_finishes_as_cancelled_after_two_deltas() {
    // The sink accepts two deltas and then reports `Closed`; the third push
    // (the tool call) is refused and must not be recorded.
    let sink = RecordingSink::closing_after(2);
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = ctx(&limits, &cancel);

    let completion = block_on(StreamingProvider.complete(request(), &sink, &ctx)).unwrap();
    assert_eq!(completion.finish_reason, FinishReason::Cancelled);
    assert_eq!(
        sink.items(),
        vec![
            Recorded::Text("Hel".to_owned()),
            Recorded::Text("lo".to_owned()),
        ],
        "no delta may be pushed after the sink closed"
    );
}

#[test]
fn a_cancelled_sink_aborts_the_call() {
    // The sink accepts one delta and then reports `Cancelled`.
    let sink = RecordingSink::closing_with(1, SinkClosed::Cancelled);
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = ctx(&limits, &cancel);

    let outcome = block_on(StreamingProvider.complete(request(), &sink, &ctx));
    assert_eq!(outcome, Err(ProviderError::Aborted));
    assert_eq!(sink.items(), vec![Recorded::Text("Hel".to_owned())]);
}

#[test]
fn a_sink_closed_before_the_first_delta_stops_everything() {
    let sink = RecordingSink::closing_after(0);
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = ctx(&limits, &cancel);

    let completion = block_on(StreamingProvider.complete(request(), &sink, &ctx)).unwrap();
    assert_eq!(completion.finish_reason, FinishReason::Cancelled);
    assert!(sink.items().is_empty());
}

#[test]
fn a_cancelled_call_returns_aborted_within_two_seconds() {
    let sink = RecordingSink::recording();
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let trigger = cancel.clone();
    let ctx = ctx(&limits, &cancel);
    // Start the clock before the canceller thread is spawned, so the 50 ms
    // lower bound cannot fail on a sub-millisecond scheduling race.
    let started = Instant::now();
    let canceller = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        trigger.cancel();
    });

    let outcome = block_on(CancelAwareProvider.complete(request(), &sink, &ctx));
    let elapsed = started.elapsed();
    canceller.join().unwrap();

    assert_eq!(outcome, Err(ProviderError::Aborted));
    assert!(
        elapsed >= Duration::from_millis(50),
        "the call returned before cancellation arrived: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "abort took {elapsed:?}, over the 2 s budget"
    );
}

#[test]
fn a_pre_cancelled_call_returns_aborted_immediately() {
    let sink = RecordingSink::recording();
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    cancel.cancel();
    let ctx = ctx(&limits, &cancel);

    let started = Instant::now();
    let outcome = block_on(CancelAwareProvider.complete(request(), &sink, &ctx));
    let elapsed = started.elapsed();

    assert_eq!(outcome, Err(ProviderError::Aborted));
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
}

#[test]
fn credentials_are_redacted_in_debug_output() {
    const SECRET: &str = "sk-secret";
    let handle = CredentialHandle::new(SECRET);
    assert_eq!(handle.expose(), SECRET);
    assert_eq!(handle.clone().expose(), SECRET);

    let value = rsia_extension::SecretValue::new(SECRET);
    assert_eq!(value.expose(), SECRET);
    let debug = format!("{value:?}");
    assert_eq!(debug, "[redacted]");
    let handle = CredentialHandle::from_secret(value);
    assert_eq!(handle.expose(), SECRET);

    let debug = format!("{handle:?}");
    assert!(debug.contains("redacted"), "{debug}");
    assert!(!debug.contains(SECRET), "{debug}");

    let mut req = request();
    req.credential = Some(handle);
    let debug = format!("{req:?}");
    assert!(debug.contains("redacted"), "{debug}");
    assert!(!debug.contains(SECRET), "{debug}");
}

#[test]
fn a_new_request_has_no_credential() {
    let req = CompletionRequest::new("test-model", vec![], vec![], 1024);
    assert!(req.credential.is_none());
    assert_eq!(req.model, "test-model");
    assert!(req.messages.is_empty());
    assert!(req.tools.is_empty());
    assert_eq!(req.max_output_tokens, 1024);

    let tools = vec![ToolSpec::new(
        ToolId::new("fs.read").unwrap(),
        "fs_read",
        "Reads a file",
        serde_json::json!({ "type": "object" }),
        ToolSource::Builtin,
    )];
    let req = CompletionRequest::new("test-model", vec![], tools, 16);
    assert_eq!(req.tools.len(), 1);
    assert_eq!(req.max_output_tokens, 16);
}

#[test]
fn a_request_can_carry_the_kernel_message_id() {
    let req = CompletionRequest::new("test-model", vec![], vec![], 1024);
    assert!(req.message_id.is_none());

    let id = MessageId::new();
    let req = req.with_message_id(id);
    assert_eq!(req.message_id, Some(id));
    let debug = format!("{req:?}");
    assert!(debug.contains("message_id"), "{debug}");
}
