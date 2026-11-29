//! The daemon's OAuth refresh manager (spec 137).
//!
//! One provider has at most one refresh in flight: concurrent resolutions
//! serialize on a per-provider flight lock, and every waiter re-reads the store
//! so it adopts the bundle the first refresh rotated instead of posting a
//! second request. A permanent rejection marks the exact bundle that was
//! rejected as unusable, so the same bundle is not retried until it changes.
//!
//! No token, response body, or `error_description` is stored or logged here:
//! every failure is a [`RefreshError`] category.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use rsia_core::config::ProviderConfig;
use rsia_extension::{CredentialHandle, SeamFuture, SecretValue};

use crate::secret::{SecretError, SecretScrubber, SecretSource, SecretStore};

use super::OAuthError;
use super::client::{RefreshError, refresh_tokens};
use super::tokens::OAuthTokens;
use super::transport::{
    OAuthClock, ReqwestTokenTransport, SystemOAuthClock, TokenResponse, TokenTransport,
};

/// Refreshes OAuth token bundles on demand with single-flight per provider.
pub struct OAuthTokenManager {
    transport: Arc<dyn TokenTransport>,
    clock: Arc<dyn OAuthClock>,
    /// One async lock per provider id; the std lock is only held to look up
    /// or insert the entry, never across an await.
    flights: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// The fingerprint of the last bundle a provider permanently rejected.
    unusable: Mutex<HashMap<String, String>>,
}

impl OAuthTokenManager {
    /// Build a manager over an injected transport and clock.
    #[must_use]
    pub fn new(transport: Arc<dyn TokenTransport>, clock: Arc<dyn OAuthClock>) -> Self {
        Self {
            transport,
            clock,
            flights: Mutex::new(HashMap::new()),
            unusable: Mutex::new(HashMap::new()),
        }
    }

    /// Build a manager with the real `reqwest` transport.
    ///
    /// # Errors
    ///
    /// Returns [`OAuthError::Transport`] when the HTTP client cannot be built.
    pub fn with_reqwest(clock: Arc<dyn OAuthClock>) -> Result<Self, OAuthError> {
        let transport = Arc::new(ReqwestTokenTransport::new()?);
        Ok(Self::new(transport, clock))
    }

    /// A manager whose transport fails every request.
    ///
    /// Startup test fixtures use this; anything that needs a refresh reports
    /// [`RefreshError::Transient`], so a test never reaches the network.
    #[must_use]
    pub fn disabled() -> Self {
        Self::new(Arc::new(DisabledTokenTransport), Arc::new(SystemOAuthClock))
    }

    /// Resolve one purpose-built credential handle from an `oat1:` bundle.
    ///
    /// When the bundle does not need a refresh, its access token is registered
    /// with `scrubber` and returned. Otherwise the manager takes the provider's
    /// flight lock, re-reads `store` (a concurrent refresh may have rotated the
    /// bundle), and refreshes only if the re-read bundle still needs one. A
    /// successful refresh is written back as one bundle and both tokens are
    /// registered.
    ///
    /// # Errors
    ///
    /// [`RefreshError::Corrupt`] for an undecodable bundle,
    /// [`RefreshError::Missing`] when the store has no entry,
    /// [`RefreshError::Unconfigured`] when the provider has no OAuth table,
    /// [`RefreshError::Unusable`] when the bundle carries no refresh token,
    /// [`RefreshError::Permanent`] for an authorization-server rejection (and
    /// until that fingerprint changes), and [`RefreshError::Transient`] or
    /// [`RefreshError::Persist`] otherwise.
    pub async fn resolve_bundle(
        &self,
        provider: &ProviderConfig,
        store: Arc<dyn SecretStore>,
        source: &SecretSource,
        raw: &str,
        scrubber: &SecretScrubber,
    ) -> Result<CredentialHandle, RefreshError> {
        let mut bundle = decode(raw)?;
        if !bundle.needs_refresh(self.clock.now_ms()) {
            register(scrubber, &bundle);
            return Ok(handle(&bundle));
        }
        let mut fingerprint = OAuthTokens::fingerprint(raw);
        if self.is_unusable(&provider.provider_id, &fingerprint) {
            return Err(RefreshError::Permanent);
        }
        let flight = self.flight(&provider.provider_id);
        let _guard = flight.lock().await;
        // A waiter that lost the race re-reads the store: the first refresh
        // wrote a rotated bundle, and adopting it is the whole point of
        // single-flight.
        let fresh = read(Arc::clone(&store), source.clone()).await?;
        if fresh.expose() != raw {
            bundle = decode(fresh.expose())?;
            fingerprint = OAuthTokens::fingerprint(fresh.expose());
            if !bundle.needs_refresh(self.clock.now_ms()) {
                register(scrubber, &bundle);
                return Ok(handle(&bundle));
            }
        }
        if self.is_unusable(&provider.provider_id, &fingerprint) {
            return Err(RefreshError::Permanent);
        }
        let oauth = provider.oauth.as_ref().ok_or(RefreshError::Unconfigured)?;
        let refreshed =
            refresh_tokens(oauth, &bundle, self.transport.as_ref(), self.clock.as_ref()).await;
        match refreshed {
            Ok(tokens) => {
                // Encoding can only fail validation or the size cap; either
                // way the bundle cannot be persisted, so it reads the same as
                // a failed write and never carries token bytes.
                let encoded = tokens.encode().map_err(|_| RefreshError::Persist)?;
                let write_source = source.clone();
                tokio::task::spawn_blocking(move || store.put(&write_source, encoded))
                    .await
                    .map_err(|_| RefreshError::Persist)?
                    .map_err(|_| RefreshError::Persist)?;
                self.clear_unusable(&provider.provider_id);
                register(scrubber, &tokens);
                Ok(handle(&tokens))
            }
            Err(error) => {
                // `refresh_tokens` can return `Unusable`, `Transient`, or
                // `Permanent`, never `Unconfigured`: that variant exits above
                // at the `provider.oauth` lookup, so a missing OAuth table is
                // not remembered as a rejection and a later config fix can
                // still refresh this same bundle.
                if matches!(error, RefreshError::Permanent) {
                    self.mark_unusable(&provider.provider_id, &fingerprint);
                }
                Err(error)
            }
        }
    }

    /// The async lock for one provider, created on first use.
    fn flight(&self, provider_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut flights = self.flights.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(flights.entry(provider_id.to_owned()).or_default())
    }

    /// Whether this exact bundle was permanently rejected.
    fn is_unusable(&self, provider_id: &str, fingerprint: &str) -> bool {
        self.unusable
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(provider_id)
            .is_some_and(|marked| marked == fingerprint)
    }

    /// Remember that `fingerprint` was permanently rejected.
    fn mark_unusable(&self, provider_id: &str, fingerprint: &str) {
        self.unusable
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(provider_id.to_owned(), fingerprint.to_owned());
    }

    /// Forget a provider's rejection marker after a successful refresh.
    fn clear_unusable(&self, provider_id: &str) {
        self.unusable
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(provider_id);
    }
}

/// Decode a bundle, reducing every decode failure to [`RefreshError::Corrupt`].
fn decode(raw: &str) -> Result<OAuthTokens, RefreshError> {
    OAuthTokens::decode(raw).map_err(|_| RefreshError::Corrupt)
}

/// Read the stored bundle on the blocking pool.
async fn read(
    store: Arc<dyn SecretStore>,
    source: SecretSource,
) -> Result<SecretValue, RefreshError> {
    tokio::task::spawn_blocking(move || store.get(&source))
        .await
        .map_err(|_| RefreshError::Transient)?
        .map_err(|error| match error {
            SecretError::NotFound => RefreshError::Missing,
            _ => RefreshError::Transient,
        })
}

/// Register the access token and, when present, the refresh token.
fn register(scrubber: &SecretScrubber, tokens: &OAuthTokens) {
    scrubber.register(&SecretValue::new(tokens.access_token.clone()));
    if let Some(refresh) = &tokens.refresh_token {
        scrubber.register(&SecretValue::new(refresh.clone()));
    }
}

/// Build the handle for the access token.
fn handle(tokens: &OAuthTokens) -> CredentialHandle {
    CredentialHandle::from_secret(SecretValue::new(tokens.access_token.clone()))
}

/// A transport whose every request fails before it reaches the network.
struct DisabledTokenTransport;

impl TokenTransport for DisabledTokenTransport {
    fn post_form<'a>(
        &'a self,
        _url: &'a str,
        _fields: &'a [(String, String)],
    ) -> SeamFuture<'a, Result<TokenResponse, OAuthError>> {
        Box::pin(async { Err(OAuthError::Transport) })
    }
}
