//! Object-safe dispatch over the seam traits.
//!
//! A host call resolves its route synchronously, then returns a future that
//! owns everything it needs: the route `Arc`, a copy of the [`CallCtx`], and
//! the request. Resolution is therefore part of the call expression, not of
//! the first poll: a missing route fails before the caller ever awaits, and a
//! route that disappears afterwards cannot turn a resolved call into a
//! different error.
//!
//! Every extension future is polled inside [`Guarded`]. A panic in the
//! implementation is caught, counted against the registration, and reported as
//! an internal error; the panic payload itself is discarded so it can never
//! reach a client through an error message. The third caught panic takes the
//! registration out of the visible set without unregistering it, so a caller
//! that still holds the id learns `Degraded` instead of calling the broken
//! implementation again.
//!
//! Timeout racing (feature 45) and output truncation (feature 46) are not part
//! of the seam and are not implemented here.

use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::task::{Context, Poll};

use crate::ctx::CallCtx;
use crate::error::{ProviderError, SandboxError, ToolError};
use crate::future::SeamFuture;
use crate::ids::ProviderId;
use crate::provider::{Completion, CompletionRequest, DeltaSink};
use crate::registration::RegistrationHost;
use crate::sandbox::{SandboxOutput, SandboxRequest};
use crate::tool::{ToolCall, ToolResult};

impl RegistrationHost {
    /// Invokes a registered tool by its tool id.
    ///
    /// The route is resolved before this returns, so a missing tool is
    /// [`ToolError::ToolNotFound`] and a degraded one is
    /// [`ToolError::Degraded`] without awaiting anything.
    ///
    /// # Errors
    ///
    /// Returns the route error, the implementation's own error, or
    /// [`ToolError::InternalError`] when the implementation panicked.
    pub fn invoke_tool<'a>(
        &'a self,
        call: ToolCall,
        ctx: &'a CallCtx<'_>,
    ) -> SeamFuture<'a, Result<ToolResult, ToolError>> {
        let routed = self.tool_entry(&call.tool_id);
        let host = self.clone();
        let ctx = *ctx;
        // The invocation happens inside the boxed future, so a provider that
        // panics while building its own future is caught as well.
        Box::pin(async move {
            let (registration_id, provider) = routed?;
            let outcome =
                Guarded::new(Box::pin(async move { provider.invoke(call, &ctx).await })).await;
            match outcome {
                Ok(result) => result,
                Err(_payload) => {
                    host.record_panic(registration_id);
                    Err(ToolError::InternalError)
                }
            }
        })
    }

    /// Runs one completion on the provider registered under `id`.
    ///
    /// Mirrors [`Provider::complete`](crate::provider::Provider::complete): the
    /// returned future borrows `self`, the sink, and the call context.
    ///
    /// # Errors
    ///
    /// Returns the route error, the provider's own error, or
    /// [`ProviderError::InternalError`] when the provider panicked.
    pub fn complete<'a>(
        &'a self,
        id: &ProviderId,
        req: CompletionRequest,
        sink: &'a dyn DeltaSink,
        ctx: &'a CallCtx<'_>,
    ) -> SeamFuture<'a, Result<Completion, ProviderError>> {
        let routed = self.provider_entry(id);
        let host = self.clone();
        let ctx = *ctx;
        Box::pin(async move {
            let (registration_id, provider) = routed?;
            let outcome =
                Guarded::new(Box::pin(
                    async move { provider.complete(req, sink, &ctx).await },
                ))
                .await;
            match outcome {
                Ok(result) => result,
                Err(_payload) => {
                    host.record_panic(registration_id);
                    Err(ProviderError::InternalError)
                }
            }
        })
    }

    /// Executes one command in the registered sandbox.
    ///
    /// # Errors
    ///
    /// Returns the route error, the sandbox's own error, or
    /// [`SandboxError::InternalError`] when the sandbox panicked.
    pub fn execute<'a>(
        &'a self,
        req: SandboxRequest,
        ctx: &'a CallCtx<'_>,
    ) -> SeamFuture<'a, Result<SandboxOutput, SandboxError>> {
        let routed = self.sandbox_entry();
        let host = self.clone();
        let ctx = *ctx;
        Box::pin(async move {
            let (registration_id, sandbox) = routed?;
            let outcome =
                Guarded::new(Box::pin(async move { sandbox.execute(req, &ctx).await })).await;
            match outcome {
                Ok(result) => result,
                Err(_payload) => {
                    host.record_panic(registration_id);
                    Err(SandboxError::InternalError)
                }
            }
        })
    }
}

/// Wraps one extension future and converts a panic into an error.
///
/// The payload is kept out of [`Guarded`]'s success path entirely: the caller
/// receives `Err(String)` and maps it to a fixed internal error, so a panic
/// message cannot leak into a client-visible error.
struct Guarded<'a, T> {
    inner: SeamFuture<'a, T>,
}

impl<'a, T> Guarded<'a, T> {
    fn new(inner: SeamFuture<'a, T>) -> Self {
        Self { inner }
    }
}

impl<T> Future for Guarded<'_, T> {
    type Output = Result<T, ()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // `SeamFuture` is a boxed, therefore `Unpin`, future, so the projection
        // needs no `unsafe`.
        let this = self.get_mut();
        let polled = std::panic::catch_unwind(AssertUnwindSafe(|| this.inner.as_mut().poll(cx)));
        match polled {
            Ok(Poll::Ready(value)) => Poll::Ready(Ok(value)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(_payload) => Poll::Ready(Err(())),
        }
    }
}
