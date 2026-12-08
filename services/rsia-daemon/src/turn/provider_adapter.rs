//! The credential-attaching provider adapter (spec 44.2 §3.3).

use std::sync::Arc;

use rsia_extension::{
    CallCtx, Completion, CompletionRequest, CredentialHandle, DeltaSink, Provider, ProviderError,
    ProviderId, SeamFuture,
};

use super::route::{RouteSlot, RoutingProvider};

/// The providers one turn resolved from its frozen context.
///
/// A single-provider turn carries no slots and one credential; a routed turn
/// carries one slot per frozen entry, and its primary is the preferred
/// candidate the receipt names.
pub(crate) struct ResolvedProvider {
    /// The preferred candidate's provider instance.
    pub(crate) primary: Arc<dyn Provider>,
    /// The preferred candidate's credential, when it resolved.
    pub(crate) primary_credential: Option<CredentialHandle>,
    /// One slot per frozen route entry; empty for a single-provider turn.
    pub(crate) slots: Vec<RouteSlot>,
}

/// Attaches the turn's resolved credential to every request before delegating.
pub struct DaemonProvider<'a> {
    provider: &'a dyn Provider,
    credential: Option<CredentialHandle>,
}

impl<'a> DaemonProvider<'a> {
    /// Wrap one provider with the credential resolved for this turn.
    #[must_use]
    pub fn new(provider: &'a dyn Provider, credential: Option<CredentialHandle>) -> Self {
        Self {
            provider,
            credential,
        }
    }
}

impl Provider for DaemonProvider<'_> {
    fn id(&self) -> ProviderId {
        self.provider.id()
    }

    fn complete<'a>(
        &'a self,
        mut req: CompletionRequest,
        sink: &'a dyn DeltaSink,
        ctx: &'a CallCtx<'_>,
    ) -> SeamFuture<'a, Result<Completion, ProviderError>> {
        req.credential = self.credential.clone();
        self.provider.complete(req, sink, ctx)
    }
}

/// The provider the turn loop calls: one adapter or the routed plan.
pub(crate) enum TurnProvider<'a> {
    /// A turn whose context froze no route.
    Single(DaemonProvider<'a>),
    /// A turn that walks its frozen candidates before the first delta.
    Routed(RoutingProvider<'a>),
    /// The Session already reached its budget at admission.
    Stopped,
}

impl Provider for TurnProvider<'_> {
    fn id(&self) -> ProviderId {
        match self {
            Self::Single(provider) => provider.id(),
            Self::Routed(provider) => provider.id(),
            Self::Stopped => ProviderId::new("stopped").expect("static id"),
        }
    }

    fn meters_failed_attempts(&self) -> bool {
        matches!(self, Self::Routed(_))
    }

    fn complete<'a>(
        &'a self,
        req: CompletionRequest,
        sink: &'a dyn DeltaSink,
        ctx: &'a CallCtx<'_>,
    ) -> SeamFuture<'a, Result<Completion, ProviderError>> {
        match self {
            Self::Single(provider) => provider.complete(req, sink, ctx),
            Self::Routed(provider) => provider.complete(req, sink, ctx),
            Self::Stopped => Box::pin(async { Err(ProviderError::Aborted) }),
        }
    }
}
