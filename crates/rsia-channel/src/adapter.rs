//! The channel adapter and inbound ingress seams (spec 110 §3.3).

use std::sync::Arc;

use rsia_extension::SeamFuture;
use rsia_protocol::ChannelId;

use crate::types::{
    ApprovalCard, ChannelCapabilities, ChannelError, ChannelLifecycle, ConversationKey,
    InboundEvent, IngestOutcome, ListenerHealth, OutboundDraft, OutboundPart, SendFailure,
    SentPart,
};

/// One platform bot: listening, rendering, and sending.
///
/// `capabilities` and `render` are pure functions, so parts can be generated
/// and tested without a network. `start` returns only once listening has
/// stopped; `stop` may be called at any time.
pub trait ChannelAdapter: Send + Sync {
    fn id(&self) -> ChannelId;

    /// Pure: no disk, network, or clock.
    fn capabilities(&self) -> ChannelCapabilities;

    /// Start listening. The future resolves when listening has stopped.
    fn start(&self, ingress: Arc<dyn InboundIngress>) -> SeamFuture<'_, Result<(), ChannelError>>;

    fn stop(&self) -> SeamFuture<'_, ()>;

    /// Pure: a redacted draft becomes ordered parts.
    fn render(&self, draft: &OutboundDraft) -> Result<Vec<OutboundPart>, ChannelError>;

    /// The rendering form of an approval prompt; by default text only, exactly
    /// as 45.3 sends it today.
    ///
    /// An adapter that can place buttons overrides this and returns
    /// [`PartFormat::Card`]. An approval prompt is a single part; an
    /// implementation returns [`PartFormat::Plain`] when the serialized card
    /// exceeds the platform limit.
    fn render_approval(&self, card: &ApprovalCard) -> OutboundPart {
        card.plain_part()
    }

    /// Start the platform's "working" indicator. The default is a no-op; a
    /// failure is logged by the adapter and never fails the turn.
    fn activity_start(&self, _key: &ConversationKey) -> SeamFuture<'_, ()> {
        Box::pin(async {})
    }

    /// Stop the indicator started by [`Self::activity_start`]. Idempotent.
    fn activity_stop(&self, _key: &ConversationKey) -> SeamFuture<'_, ()> {
        Box::pin(async {})
    }

    /// Send one part to `key`, optionally anchored as a reply to a platform
    /// message id.
    fn send(
        &self,
        key: &ConversationKey,
        part: &OutboundPart,
        reply_to: Option<&str>,
    ) -> SeamFuture<'_, Result<SentPart, SendFailure>>;

    /// Add a reaction receipt to a platform message and return its reaction id.
    ///
    /// Failure is logged and does not affect the turn.
    fn add_reaction(
        &self,
        key: &ConversationKey,
        platform_message_id: &str,
        emoji: &str,
    ) -> SeamFuture<'_, Result<Option<String>, ChannelError>>;

    /// Remove a reaction receipt. `NotFound` counts as success.
    fn remove_reaction(
        &self,
        key: &ConversationKey,
        platform_message_id: &str,
        reaction_id: &str,
    ) -> SeamFuture<'_, Result<(), ChannelError>>;

    /// Edit one already-sent card in place, best effort.
    ///
    /// `false` means the platform did not take the edit; the caller keeps the
    /// previously sent content. The default adapter cannot edit.
    fn update_message(
        &self,
        _key: &ConversationKey,
        _platform_message_id: &str,
        _part: &OutboundPart,
    ) -> SeamFuture<'_, bool> {
        Box::pin(async { false })
    }

    /// Synchronous and I/O-free: reads the adapter's own last result.
    fn health(&self) -> ListenerHealth;

    /// How many reconnect attempts the listener has made since it started.
    fn reconnect_attempts(&self) -> u32 {
        0
    }
}

/// The admission port an adapter hands inbound events to.
pub trait InboundIngress: Send + Sync {
    /// `Ok` means the event has a conclusion and may be acknowledged. `Err`
    /// means a transient failure, so the adapter must not acknowledge it and
    /// lets the platform redeliver.
    fn ingest(&self, event: InboundEvent) -> SeamFuture<'_, Result<IngestOutcome, ChannelError>>;

    /// A membership change the daemon must reflect in its bindings.
    ///
    /// `Ok` means the event has a conclusion and may be acknowledged.
    fn lifecycle(&self, event: ChannelLifecycle) -> SeamFuture<'_, Result<(), ChannelError>>;
}
