//! `Provider`, the streaming delta sink, and the provider payloads.
//!
//! A provider turns a [`CompletionRequest`] into a [`Completion`], pushing
//! text, reasoning, and tool-call deltas into a [`DeltaSink`] while it runs.
//! It never writes events itself and never resolves credentials: the kernel
//! resolves a credential and hands it over in the request (spec p22 §7). SSE
//! parsing, retries, routing, capability negotiation, and credential
//! resolution belong to features 32 and 33, not to this module.
//!
//! The credential boundary is structural. [`CredentialHandle`] has no
//! `Display`, no `Serialize`, and no `PartialEq`, and its `Debug` prints a
//! fixed marker, so a log line, an event payload, or an error message cannot
//! carry the secret by accident. Only a provider adapter calls
//! [`CredentialHandle::expose`].

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use rsia_protocol::{BlobRef, MessageId, SessionMessage};
use serde::{Deserialize, Serialize};

use crate::ctx::CallCtx;
use crate::error::{ProviderError, SinkClosed};
use crate::future::SeamFuture;
use crate::ids::ProviderId;
use crate::secret::SecretValue;
use crate::tool::ToolSpec;

/// An opaque, redacting holder for one provider credential.
///
/// Cloning shares the same secret; nothing is copied. The handle deliberately
/// implements only `Clone` and `Debug`: no `Display`, no `Serialize`, no
/// `PartialEq`, and no `Deserialize`. A provider adapter reads the secret with
/// [`CredentialHandle::expose`] and must not retain it beyond the call.
#[derive(Clone)]
pub struct CredentialHandle {
    secret: Arc<SecretValue>,
}

impl CredentialHandle {
    /// Wraps the resolved secret.
    ///
    /// This is the fixture and test path. Production code arrives as a
    /// [`SecretValue`] through [`CredentialHandle::from_secret`].
    #[must_use]
    pub fn new(secret: impl Into<String>) -> Self {
        Self::from_secret(SecretValue::new(secret))
    }

    /// Wraps an already-materialized secret.
    ///
    /// This is the production path: the store hands over a [`SecretValue`],
    /// which cannot be cloned or printed.
    #[must_use]
    pub fn from_secret(secret: SecretValue) -> Self {
        Self {
            secret: Arc::new(secret),
        }
    }

    /// Borrows the secret.
    ///
    /// Only a `Provider` adapter may call this, immediately before handing the
    /// secret to its transport. The value must not be logged, stored in a
    /// message, or returned to the kernel.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.secret.expose()
    }
}

impl fmt::Debug for CredentialHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[redacted]")
    }
}

/// One provider request.
///
/// Non-exhaustive: the kernel may add fields without breaking extension code,
/// which builds this type through [`CompletionRequest::new`]. `Clone` is the
/// only derive: serializing a request would serialize its credential.
#[non_exhaustive]
#[derive(Clone)]
pub struct CompletionRequest {
    /// The model identifier the provider should call.
    pub model: String,
    /// The conversation, in provider-agnostic protocol form.
    pub messages: Vec<SessionMessage>,
    /// The tools the model may call, already filtered and frozen for the turn.
    pub tools: Vec<ToolSpec>,
    /// The ceiling for this response, in tokens.
    pub max_output_tokens: u64,
    /// The id the kernel assigns to the assembled assistant message.
    ///
    /// `None` only keeps older constructors compiling; the kernel always sets
    /// it, and an adapter fails closed on `None` rather than inventing an id
    /// (p38.0 §3.3).
    pub message_id: Option<MessageId>,
    /// The resolved credential, when the provider needs one.
    pub credential: Option<CredentialHandle>,
    /// The reasoning effort the daemon froze for this call, as a wire spelling.
    ///
    /// `None` keeps the model's configured effort; the provider applies this
    /// value first and falls back to `ModelSpec.reasoning.effort` (p60.20).
    pub reasoning_effort: Option<String>,
    /// The image payloads this call may inline, keyed by blob reference.
    ///
    /// The map is frozen per call and never persisted: events keep the
    /// `BlobRef`, and only the wire mapping reads the bytes (spec 70.2 §3).
    pub images: BTreeMap<BlobRef, String>,
}

impl CompletionRequest {
    /// Builds a request without a credential.
    ///
    /// The kernel attaches a credential afterwards when the provider requires
    /// one; a missing credential is not an error at construction.
    #[must_use]
    pub fn new(
        model: impl Into<String>,
        messages: Vec<SessionMessage>,
        tools: Vec<ToolSpec>,
        max_output_tokens: u64,
    ) -> Self {
        Self {
            model: model.into(),
            messages,
            tools,
            max_output_tokens,
            message_id: None,
            credential: None,
            reasoning_effort: None,
            images: BTreeMap::new(),
        }
    }

    /// Attach the id the assembled assistant message must carry.
    #[must_use]
    pub fn with_message_id(mut self, message_id: MessageId) -> Self {
        self.message_id = Some(message_id);
        self
    }

    /// Attach the image payloads the wire mapping may inline.
    #[must_use]
    pub fn with_images(mut self, images: BTreeMap<BlobRef, String>) -> Self {
        self.images = images;
        self
    }

    /// Attach the effort the request must send instead of the configured one.
    #[must_use]
    pub fn with_reasoning_effort(mut self, effort: impl Into<String>) -> Self {
        self.reasoning_effort = Some(effort.into());
        self
    }
}

impl fmt::Debug for CompletionRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CompletionRequest")
            .field("model", &self.model)
            .field("messages", &self.messages)
            .field("tools", &self.tools)
            .field("max_output_tokens", &self.max_output_tokens)
            .field("message_id", &self.message_id)
            .field("reasoning_effort", &self.reasoning_effort)
            .field("images", &self.images.len())
            .field(
                "credential",
                &self.credential.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

/// Token counts reported by a provider for one response.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    /// Prompt tokens the provider charged.
    pub input_tokens: u64,
    /// Completion tokens the provider produced.
    pub output_tokens: u64,
    /// Prompt tokens the provider served from cache; `None` means unreported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read_tokens: Option<u64>,
    /// Prompt tokens the provider wrote to cache; `None` means unreported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_tokens: Option<u64>,
    /// Reported reasoning tokens, already included in output tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u64>,
    /// The prompt total the provider charges, including cached tokens.
    ///
    /// `None` means [`Self::input_tokens`] is already the total.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_tokens_total: Option<u64>,
}

impl Usage {
    /// The prompt total, falling back to the billed input tokens.
    #[must_use]
    pub fn prompt_tokens_total(&self) -> u64 {
        self.prompt_tokens_total.unwrap_or(self.input_tokens)
    }
}

/// Why a provider stopped generating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishReason {
    /// The model reached a natural stop.
    Stop,
    /// The output ceiling was reached.
    Length,
    /// The model asked to call one or more tools.
    ToolCalls,
    /// The call was cancelled or the sink closed.
    Cancelled,
}

impl FinishReason {
    /// The frozen wire name, for diagnostics and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::Length => "length",
            Self::ToolCalls => "tool_calls",
            Self::Cancelled => "cancelled",
        }
    }
}

/// The final outcome of one provider call.
///
/// The message is a normal protocol message, so the kernel appends it without
/// translating a provider-specific shape.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Completion {
    /// The assembled assistant message.
    pub message: SessionMessage,
    /// The token counts the provider reported.
    pub usage: Usage,
    /// Why generation stopped.
    pub finish_reason: FinishReason,
}

impl Completion {
    /// Builds a completion from its assembled message and metadata.
    #[must_use]
    pub fn new(message: SessionMessage, usage: Usage, finish_reason: FinishReason) -> Self {
        Self {
            message,
            usage,
            finish_reason,
        }
    }
}

/// One streamed fragment of a tool call.
///
/// Providers stream a tool call in pieces: the first delta usually carries the
/// `id` and `name`, later deltas only extend `arguments_delta`. `index`
/// identifies which call in the response the fragment belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallDelta {
    /// Position of the call in the response.
    pub index: u32,
    /// The call identifier, present on the first fragment only.
    pub id: Option<String>,
    /// The tool name, present on the first fragment only.
    pub name: Option<String>,
    /// The next slice of the JSON argument document.
    pub arguments_delta: String,
}

/// The sink a provider pushes streamed fragments into.
///
/// The kernel owns the implementation. A provider must check every result and
/// stop streaming, then release its connection, as soon as the sink reports
/// [`SinkClosed`] (spec p22 §4.4). The mapping is fixed and belongs to the
/// provider implementation:
///
/// - [`SinkClosed::Cancelled`] means the consumer cancelled, so the call
///   returns [`ProviderError::Aborted`].
/// - [`SinkClosed::Closed`] means the consumer finished or went away, so the
///   call returns `Ok(Completion)` with [`FinishReason::Cancelled`] and
///   whatever message was assembled so far.
///
/// The sink is shared across the call, which is why every method takes
/// `&self`.
pub trait DeltaSink: Send + Sync {
    /// Pushes one piece of visible text.
    ///
    /// # Errors
    ///
    /// Returns `SinkClosed` when the consumer went away; the provider must stop.
    fn text(&self, delta: &str) -> Result<(), SinkClosed>;

    /// Pushes one piece of reasoning text.
    ///
    /// # Errors
    ///
    /// Returns `SinkClosed` when the consumer went away; the provider must stop.
    fn reasoning(&self, delta: &str) -> Result<(), SinkClosed>;

    /// Pushes one tool-call fragment.
    ///
    /// # Errors
    ///
    /// Returns `SinkClosed` when the consumer went away; the provider must stop.
    fn tool_call(&self, delta: &ToolCallDelta) -> Result<(), SinkClosed>;
}

/// An extension that produces model completions.
///
/// The trait is exactly two methods: `id` names the provider, `complete` runs
/// one call. The kernel owns retries, routing, and credential resolution.
///
/// The lifetime on `complete` is explicit so the returned future may borrow
/// every input, including the sink and the call context. That is what lets a
/// provider keep streaming deltas across suspend points instead of pushing a
/// burst before it returns the future.
pub trait Provider: Send + Sync {
    /// Returns the identifier this provider is registered under.
    fn id(&self) -> ProviderId;

    /// Whether this adapter meters its own failed candidate calls.
    fn meters_failed_attempts(&self) -> bool {
        false
    }

    /// Runs one completion, pushing deltas into `sink`.
    ///
    /// The returned future borrows `self`, `sink`, and `ctx`, so it may keep
    /// pushing deltas across suspend points and must finish before any of them
    /// is dropped.
    ///
    /// # Errors
    ///
    /// Returns `ProviderError` when no completion can be produced, for example
    /// when the call was cancelled (`ProviderError::Aborted`, including when
    /// the sink reports [`SinkClosed::Cancelled`]), the endpoint is
    /// unreachable, or the provider rejected the credential. A sink that
    /// reports [`SinkClosed::Closed`] is not an error: the call returns
    /// `Ok(Completion)` with [`FinishReason::Cancelled`].
    fn complete<'a>(
        &'a self,
        req: CompletionRequest,
        sink: &'a dyn DeltaSink,
        ctx: &'a CallCtx<'_>,
    ) -> SeamFuture<'a, Result<Completion, ProviderError>>;
}

#[cfg(test)]
mod tests {
    use super::FinishReason;

    #[test]
    fn clones_share_one_buffer_and_the_last_drop_releases_it() {
        let handle = super::CredentialHandle::new("sk-live");
        let shared = std::sync::Arc::downgrade(&handle.secret);
        let clone = handle.clone();
        assert!(shared.upgrade().is_some(), "the original keeps it alive");
        drop(handle);
        assert!(shared.upgrade().is_some(), "the clone keeps it alive");
        drop(clone);
        assert!(
            shared.upgrade().is_none(),
            "the last drop releases the buffer that zeroizes"
        );
    }

    #[test]
    fn as_str_matches_the_serialized_wire_name() {
        for reason in [
            FinishReason::Stop,
            FinishReason::Length,
            FinishReason::ToolCalls,
            FinishReason::Cancelled,
        ] {
            let wire = serde_json::to_value(reason).expect("the finish reason serializes");
            assert_eq!(wire, serde_json::Value::String(reason.as_str().to_owned()));
        }
    }
}
