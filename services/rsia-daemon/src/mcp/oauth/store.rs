//! Private storage for MCP OAuth credentials.
//!
//! Every server's token bundle is one encrypted entry at `store:mcp/<server>`
//! in the managed credential store. Locking, atomic replacement, and `0600`
//! file modes belong to that store; this module owns the bundle JSON shape, the
//! entry id, the size check, and the error classification.

use std::fmt::{self, Write as _};
use std::sync::Arc;

use rsia_extension::SecretValue;
use rsia_provider::secret::{MAX_SECRET_BYTES, SecretError, SecretSource, SecretStore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The bundle version this build writes.
const BUNDLE_VERSION: u32 = 1;
/// The entry-id namespace for OAuth token bundles.
const ENTRY_NAMESPACE: &str = "mcp";
/// The number of hex characters in a fingerprint: four SHA-256 bytes.
const FINGERPRINT_HEX_CHARS: usize = 8;

/// The MCP OAuth credential store: one bundle per server.
///
/// The store holds only the shared secret backend, so cloning it is cheap and
/// every clone addresses the same entries. All backend work runs on a blocking
/// thread.
#[derive(Clone)]
pub(crate) struct TokenStore {
    secrets: Arc<dyn SecretStore>,
}

/// The entry id a server's bundle lives under.
fn source_for(server: &str) -> SecretSource {
    SecretSource::Store {
        entry_id: format!("{ENTRY_NAMESPACE}/{server}"),
    }
}

impl TokenStore {
    /// A store over the managed credential backend.
    pub(crate) fn new(secrets: Arc<dyn SecretStore>) -> Self {
        Self { secrets }
    }

    /// Read the token bundle for `server`.
    ///
    /// A missing entry answers `None`. An entry that does not decode, or that
    /// carries a version this build does not write, answers
    /// `Err(TokenStoreError::Corrupt)` so callers can record a corrupt
    /// outcome; the next successful `save` replaces it whole and repairs it.
    ///
    /// # Errors
    ///
    /// Returns [`TokenStoreError::Corrupt`] when the entry does not decode or
    /// its version is not the one this build writes, and
    /// [`TokenStoreError::Io`] when the backend cannot be read.
    pub(crate) async fn load(&self, server: &str) -> Result<Option<TokenRecord>, TokenStoreError> {
        let secrets = Arc::clone(&self.secrets);
        let server = server.to_owned();
        blocking(move || load_blocking(secrets.as_ref(), &server)).await
    }

    /// Write the token bundle for `server`, replacing any previous bundle.
    ///
    /// # Errors
    ///
    /// Returns [`TokenStoreError::TooLarge`] when the encoded bundle exceeds
    /// the store's per-entry limit (nothing is written),
    /// [`TokenStoreError::Corrupt`] when the bundle cannot be serialized or the
    /// store refuses it as corrupt, and [`TokenStoreError::Io`] on any other
    /// backend failure.
    pub(crate) async fn save(
        &self,
        server: &str,
        record: &TokenRecord,
    ) -> Result<(), TokenStoreError> {
        let secrets = Arc::clone(&self.secrets);
        let server = server.to_owned();
        let bundle = TokenBundleWire::from_record(record);
        blocking(move || save_blocking(secrets.as_ref(), &server, &bundle)).await
    }

    /// Delete the token bundle for `server`; a missing bundle is a no-op.
    ///
    /// # Errors
    ///
    /// Returns [`TokenStoreError::Corrupt`] when the store refuses the delete
    /// as corrupt, and [`TokenStoreError::Io`] on any other backend failure.
    #[cfg(test)]
    pub(crate) async fn remove(&self, server: &str) -> Result<(), TokenStoreError> {
        let secrets = Arc::clone(&self.secrets);
        let server = server.to_owned();
        blocking(move || remove_blocking(secrets.as_ref(), &server)).await
    }
}

/// Run one backend transaction on a blocking thread.
async fn blocking<T, F>(work: F) -> Result<T, TokenStoreError>
where
    F: FnOnce() -> Result<T, TokenStoreError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(work).await.map_err(|error| {
        tracing::warn!(error = %error, "mcp oauth credential task failed");
        TokenStoreError::Io
    })?
}

/// Read and decode one server's bundle.
fn load_blocking(
    secrets: &dyn SecretStore,
    server: &str,
) -> Result<Option<TokenRecord>, TokenStoreError> {
    let value = match secrets.get(&source_for(server)) {
        Ok(value) => value,
        Err(SecretError::NotFound) => return Ok(None),
        Err(error) => {
            tracing::warn!(
                server,
                error = %error,
                "mcp oauth credential read failed"
            );
            return Err(classify(error));
        }
    };
    let bundle: TokenBundleWire = match serde_json::from_str(value.expose()) {
        Ok(bundle) => bundle,
        Err(_) => {
            // The decode error can quote the document, so it is never logged.
            tracing::warn!(server, "mcp oauth credential entry is corrupt");
            return Err(TokenStoreError::Corrupt);
        }
    };
    // A bundle written by a newer build may carry fields this build would drop
    // on the next write, so it is refused whole.
    if bundle.version != BUNDLE_VERSION {
        tracing::warn!(server, "mcp oauth credential entry has an unknown version");
        return Err(TokenStoreError::Corrupt);
    }
    Ok(Some(TokenRecord::from_wire(&bundle)))
}

/// Encode and store one server's bundle.
fn save_blocking(
    secrets: &dyn SecretStore,
    server: &str,
    bundle: &TokenBundleWire,
) -> Result<(), TokenStoreError> {
    let text = serde_json::to_string(bundle).map_err(|error| {
        tracing::warn!(error = %error, "mcp oauth credential serialization failed");
        TokenStoreError::Corrupt
    })?;
    // A bundle that would not fit is refused whole; it is never truncated.
    if text.len() > MAX_SECRET_BYTES {
        tracing::warn!(
            server,
            bytes = text.len(),
            "mcp oauth credential bundle exceeds the store limit"
        );
        return Err(TokenStoreError::TooLarge);
    }
    secrets
        .put(&source_for(server), SecretValue::new(text))
        .map_err(|error| {
            tracing::warn!(server, error = %error, "mcp oauth credential write failed");
            classify(error)
        })
}

/// Delete one server's bundle; a missing bundle is a no-op.
#[cfg(test)]
fn remove_blocking(secrets: &dyn SecretStore, server: &str) -> Result<(), TokenStoreError> {
    secrets
        .delete(&source_for(server))
        .map(|_| ())
        .map_err(|error| {
            tracing::warn!(server, error = %error, "mcp oauth credential delete failed");
            classify(error)
        })
}

/// Map a backend failure onto `Corrupt` or `Io`.
///
/// `Unavailable` (the backend is busy or holds its lock) folds into `Io` on
/// purpose: every caller acts on a backend failure the same way, so the seam
/// does not preserve the difference between "busy" and "broken".
fn classify(error: SecretError) -> TokenStoreError {
    match error {
        SecretError::Corrupt => TokenStoreError::Corrupt,
        _ => TokenStoreError::Io,
    }
}

/// One server's OAuth token set.
///
/// Deliberately no `Debug`: the tokens must never reach a log line. Only
/// [`TokenRecord::fingerprint`] names a token, and it names four hash bytes.
pub(crate) struct TokenRecord {
    /// The bearer access token.
    pub access: SecretValue,
    /// The refresh token, when the authorization server issued one.
    pub refresh: Option<SecretValue>,
    /// When `access` expires, in Unix seconds.
    pub expires_at: Option<i64>,
    /// The token endpoint that issued this set.
    pub token_endpoint: String,
    /// The public client id the set was issued to.
    pub client_id: String,
    /// The MCP resource (`resource` parameter) the set is scoped to.
    pub resource: String,
    /// The granted scopes.
    pub scopes: Vec<String>,
}

impl TokenRecord {
    /// The first eight lowercase hex characters of `SHA-256(access)`.
    pub(crate) fn fingerprint(&self) -> String {
        let digest = Sha256::digest(self.access.expose().as_bytes());
        let mut fingerprint = String::with_capacity(FINGERPRINT_HEX_CHARS);
        for byte in digest.iter().take(FINGERPRINT_HEX_CHARS / 2) {
            let _ = write!(fingerprint, "{byte:02x}");
        }
        fingerprint
    }

    fn from_wire(bundle: &TokenBundleWire) -> Self {
        Self {
            access: SecretValue::new(bundle.access_token.clone()),
            refresh: bundle.refresh_token.clone().map(SecretValue::new),
            expires_at: bundle.expires_at,
            token_endpoint: bundle.token_endpoint.clone(),
            client_id: bundle.client_id.clone(),
            resource: bundle.resource.clone(),
            scopes: bundle.scopes.clone(),
        }
    }
}

/// Why a credential store operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenStoreError {
    /// Any filesystem, permission, or backend failure.
    Io,
    /// The entry cannot be decoded, or the store refused it as corrupt.
    Corrupt,
    /// The bundle would exceed the store's per-entry limit.
    TooLarge,
}

/// The exact stored bundle: one entry per server, no outer map.
#[derive(Serialize, Deserialize)]
struct TokenBundleWire {
    version: u32,
    access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<i64>,
    token_endpoint: String,
    client_id: String,
    resource: String,
    #[serde(default)]
    scopes: Vec<String>,
}

impl TokenBundleWire {
    fn from_record(record: &TokenRecord) -> Self {
        Self {
            version: BUNDLE_VERSION,
            access_token: record.access.expose().to_owned(),
            refresh_token: record
                .refresh
                .as_ref()
                .map(|value| value.expose().to_owned()),
            expires_at: record.expires_at,
            token_endpoint: record.token_endpoint.clone(),
            client_id: record.client_id.clone(),
            resource: record.resource.clone(),
            scopes: record.scopes.clone(),
        }
    }
}

impl fmt::Debug for TokenBundleWire {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TokenBundleWire")
            .field("version", &self.version)
            .field("access_token", &"[redacted]")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[redacted]"),
            )
            .field("expires_at", &self.expires_at)
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field("resource", &self.resource)
            .field("scopes", &self.scopes)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rsia_extension::SecretValue;
    use rsia_provider::secret::{
        InMemorySecretStore, MAX_SECRET_BYTES, SecretError, SecretSource, SecretState, SecretStore,
        StoreSecretStore,
    };

    use super::{TokenRecord, TokenStore, TokenStoreError};

    fn record(access: &str, refresh: Option<&str>) -> TokenRecord {
        TokenRecord {
            access: SecretValue::new(access),
            refresh: refresh.map(SecretValue::new),
            expires_at: Some(1_793_232_000),
            token_endpoint: "https://auth.example.com/token".to_owned(),
            client_id: "client-1".to_owned(),
            resource: "https://mcp.example.com".to_owned(),
            scopes: vec!["read".to_owned(), "write".to_owned()],
        }
    }

    fn assert_same(actual: &TokenRecord, expected: &TokenRecord) {
        assert_eq!(actual.access.expose(), expected.access.expose());
        assert_eq!(
            actual.refresh.as_ref().map(SecretValue::expose),
            expected.refresh.as_ref().map(SecretValue::expose)
        );
        assert_eq!(actual.expires_at, expected.expires_at);
        assert_eq!(actual.token_endpoint, expected.token_endpoint);
        assert_eq!(actual.client_id, expected.client_id);
        assert_eq!(actual.resource, expected.resource);
        assert_eq!(actual.scopes, expected.scopes);
    }

    fn source(server: &str) -> SecretSource {
        SecretSource::Store {
            entry_id: format!("mcp/{server}"),
        }
    }

    struct FailingStore(SecretError);

    impl SecretStore for FailingStore {
        fn get(&self, _: &SecretSource) -> Result<SecretValue, SecretError> {
            Err(self.0)
        }
        fn put(&self, _: &SecretSource, _: SecretValue) -> Result<(), SecretError> {
            Err(self.0)
        }
        fn delete(&self, _: &SecretSource) -> Result<bool, SecretError> {
            Err(self.0)
        }
        fn describe(&self, _: &SecretSource) -> Result<SecretState, SecretError> {
            Err(self.0)
        }
    }

    // `StoreSecretStore` is universal-only: on other platforms it answers
    // `Unavailable` for every call, so the round trip cannot run there.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_saved_token_round_trips_through_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = TokenStore::new(Arc::new(StoreSecretStore::new(dir.path())));
        let saved = record("access-token-1", Some("refresh-token-1"));

        store.save("github", &saved).await.unwrap();

        let loaded = store.load("github").await.unwrap().unwrap();
        assert_same(&loaded, &saved);
        assert_eq!(loaded.fingerprint(), saved.fingerprint());
        assert_eq!(loaded.fingerprint().len(), 8);
        assert!(
            loaded
                .fingerprint()
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "the fingerprint is lowercase hex"
        );
        assert!(
            !dir.path().join("credentials").exists(),
            "the legacy credentials directory is never written"
        );
    }

    #[tokio::test]
    async fn a_missing_entry_reads_as_no_token() {
        let store = TokenStore::new(Arc::new(InMemorySecretStore::new()));
        assert!(store.load("github").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn saving_one_server_preserves_another() {
        let store = TokenStore::new(Arc::new(InMemorySecretStore::new()));
        store
            .save("github", &record("access-github", None))
            .await
            .unwrap();
        store
            .save("linear", &record("access-linear", Some("refresh-linear")))
            .await
            .unwrap();
        assert_eq!(
            store.load("github").await.unwrap().unwrap().access.expose(),
            "access-github"
        );
        assert_eq!(
            store
                .load("linear")
                .await
                .unwrap()
                .unwrap()
                .refresh
                .as_ref()
                .map(SecretValue::expose),
            Some("refresh-linear")
        );
    }

    #[tokio::test]
    async fn removing_a_server_leaves_another_entry() {
        let store = TokenStore::new(Arc::new(InMemorySecretStore::new()));
        store.save("github", &record("a", None)).await.unwrap();
        store.save("linear", &record("b", None)).await.unwrap();
        store.remove("github").await.unwrap();
        assert!(store.load("github").await.unwrap().is_none());
        assert!(store.load("linear").await.unwrap().is_some());
        store.remove("github").await.unwrap(); // idempotent
    }

    #[tokio::test]
    async fn a_corrupt_entry_reads_as_corrupt_and_a_save_repairs_it() {
        let secrets = Arc::new(InMemorySecretStore::new());
        secrets.insert(source("github"), "{");
        let store = TokenStore::new(secrets);
        assert!(matches!(
            store.load("github").await,
            Err(TokenStoreError::Corrupt)
        ));
        store.save("github", &record("fresh", None)).await.unwrap();
        assert_eq!(
            store.load("github").await.unwrap().unwrap().access.expose(),
            "fresh"
        );
    }

    #[tokio::test]
    async fn a_bundle_from_a_newer_version_reads_as_corrupt() {
        let secrets = Arc::new(InMemorySecretStore::new());
        secrets.insert(
            source("github"),
            r#"{"version":2,"access_token":"a","token_endpoint":"t","client_id":"c","resource":"r"}"#,
        );
        let store = TokenStore::new(secrets);
        assert!(matches!(
            store.load("github").await,
            Err(TokenStoreError::Corrupt)
        ));
    }

    #[tokio::test]
    async fn a_failing_store_reports_corrupt_and_io_on_every_operation() {
        for (error, expected) in [
            (SecretError::Corrupt, TokenStoreError::Corrupt),
            (SecretError::Denied, TokenStoreError::Io),
            (SecretError::Insecure, TokenStoreError::Io),
        ] {
            let store = TokenStore::new(Arc::new(FailingStore(error)));
            assert_eq!(store.load("github").await.err(), Some(expected));
            assert_eq!(
                store.save("github", &record("a", None)).await.err(),
                Some(expected)
            );
            assert_eq!(store.remove("github").await.err(), Some(expected));
        }
    }

    #[tokio::test]
    async fn a_bundle_larger_than_the_store_limit_is_too_large() {
        let store = TokenStore::new(Arc::new(InMemorySecretStore::new()));
        let huge = "a".repeat(MAX_SECRET_BYTES);
        let error = store
            .save("github", &record(&huge, None))
            .await
            .unwrap_err();
        assert_eq!(error, TokenStoreError::TooLarge);
        assert!(
            store.load("github").await.unwrap().is_none(),
            "nothing partial is stored"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_legacy_credentials_file_is_never_read_or_migrated() {
        let dir = tempfile::tempdir().unwrap();
        let credentials = dir.path().join("credentials");
        std::fs::create_dir_all(&credentials).unwrap();
        let legacy = r#"{"version":1,"servers":{"github":{"access_token":"legacy-access","token_endpoint":"https://auth.example.com/token","client_id":"client-1","resource":"https://mcp.example.com"}}}"#;
        let path = credentials.join("mcp-tokens.json");
        std::fs::write(&path, legacy).unwrap();
        // The real store is rooted at this directory, so a migration that read
        // the legacy file would deposit an entry the load below would find.
        let store = TokenStore::new(Arc::new(StoreSecretStore::new(dir.path())));
        assert!(store.load("github").await.unwrap().is_none());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), legacy);
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_servers_saved_concurrently_keep_both_entries() {
        let dir = tempfile::tempdir().unwrap();
        let store = TokenStore::new(Arc::new(StoreSecretStore::new(dir.path())));
        let alpha_record = record("access-alpha", None);
        let beta_record = record("access-beta", None);
        let (alpha, beta) = tokio::join!(
            store.save("alpha", &alpha_record),
            store.save("beta", &beta_record),
        );
        alpha.unwrap();
        beta.unwrap();
        assert_eq!(
            store.load("alpha").await.unwrap().unwrap().access.expose(),
            "access-alpha"
        );
        assert_eq!(
            store.load("beta").await.unwrap().unwrap().access.expose(),
            "access-beta"
        );
    }
}
