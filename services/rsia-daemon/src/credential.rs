//! Daemon-owned credential writes (spec 33.6).
//!
//! `credential.put` and `credential.delete` are the only writers of a
//! CLI-supplied credential; the daemon's OAuth refresh writeback still stores
//! its bundles directly. A value crosses the wire once, inside
//! `credential.put` params, and is never echoed back in a view, an error, an
//! event, or a log line.

use std::sync::Arc;
use std::time::Duration;

use rsia_core::config::{ConfigError, PublicationSnapshot};
use rsia_protocol::{
    CredentialDeleteParams, CredentialDeleteView, CredentialEntryView, CredentialPutParams,
    CredentialPutView, CredentialStateView, CredentialStatusView, ErrorCode, ErrorObject,
};
use rsia_provider::secret::{
    KEYCHAIN_TIMEOUT, SecretError, SecretSource, SecretState, SecretValue,
};
use serde_json::{Value, json};
use tokio::task::JoinSet;

use crate::router::{ConnectionContext, DaemonShared, Handler, HandlerFuture, RequestMeta};

/// Runs one backend call on the blocking pool and bounds it by `timeout`.
///
/// Returns `None` when the call outlives the bound or panics. A backend that
/// blocks forever must not stall the request, so the worker thread is
/// abandoned rather than awaited.
pub(crate) async fn bounded<T, F>(timeout: Duration, work: F) -> Option<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    match tokio::time::timeout(timeout, tokio::task::spawn_blocking(work)).await {
        Ok(Ok(value)) => Some(value),
        Ok(Err(_)) | Err(_) => None,
    }
}

/// The frozen presence word for one backend result (spec 33.6 §3.1).
///
/// `NotFound` reads as `absent`: a put or delete found no entry to report.
#[must_use]
pub(crate) fn state_word(result: Result<SecretState, SecretError>) -> CredentialStateView {
    match result {
        Ok(SecretState::Present) => CredentialStateView::Present,
        Ok(SecretState::Absent) => CredentialStateView::Absent,
        Ok(SecretState::Unsupported) => CredentialStateView::Unsupported,
        Err(SecretError::NotFound) => CredentialStateView::Absent,
        Err(SecretError::Unavailable) => CredentialStateView::Unavailable,
        Err(SecretError::Denied) => CredentialStateView::Denied,
        Err(SecretError::Corrupt) => CredentialStateView::Corrupt,
        Err(SecretError::Insecure) => CredentialStateView::Insecure,
        Err(SecretError::Backend) => CredentialStateView::Backend,
    }
}

/// Maps one payload-free backend failure onto a wire error (spec 33.6 §3.1).
///
/// The message is the fixed `SecretError` reason, never backend text, and the
/// details carry only the reference and the frozen state word.
#[must_use]
pub(crate) fn secret_error_object(secret_ref: &str, error: SecretError) -> ErrorObject {
    let code = match error {
        SecretError::Denied => ErrorCode::Forbidden,
        SecretError::Insecure | SecretError::Corrupt => ErrorCode::Validation_,
        SecretError::Unavailable | SecretError::Backend | SecretError::NotFound => {
            ErrorCode::InternalError
        }
    };
    ErrorObject::from_code(code, error.reason()).with_details(json!({
        "secret_ref": secret_ref,
        "state": state_word(Err(error)).as_str(),
    }))
}

/// The error for a `secret_ref` that is not a managed reference.
///
/// The raw reference is echoed because it addresses the entry and is not the
/// value; the value never reaches this helper.
fn invalid_secret_ref(secret_ref: &str, error: ConfigError) -> ErrorObject {
    ErrorObject::from_code(ErrorCode::InvalidParams, error.message).with_details(json!({
        "secret_ref": secret_ref,
    }))
}

/// The fixed error for params that do not deserialize.
fn invalid_params() -> ErrorObject {
    ErrorObject::from_code(
        ErrorCode::InvalidParams,
        ErrorCode::InvalidParams.default_message(),
    )
}

/// One reference the published configuration declares, with its consumer.
///
/// `source` is absent when the authored reference does not parse for the
/// consumer that owns it, which [`state_word`] then reports as `corrupt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeclaredCredential {
    /// The stable label: `provider:<id>`, `mcp:<server>`, or
    /// `channel:<channel>/<bot_id>`.
    pub consumer: String,
    /// The authored reference, echoed back because it is not the value.
    pub secret_ref: String,
    /// The parsed backend source, or `None` when the reference is malformed.
    pub source: Option<SecretSource>,
}

/// Every credential the published deployment declares (spec 33.6 §3.1 rule 6).
///
/// References are listed once: the sort by `(secret_ref, consumer)` puts the
/// smallest consumer first for a shared reference, deduplicating by
/// `secret_ref` keeps that one, and the final sort orders the view by consumer.
/// References that do not parse stay listed with `source = None` so a broken
/// declaration is visible rather than silently dropped.
pub(crate) fn declared_credentials(snapshot: &PublicationSnapshot) -> Vec<DeclaredCredential> {
    let deployment = &snapshot.deployment;
    let mut declared = Vec::new();
    for provider in &deployment.providers {
        if let Some(raw) = &provider.secret_ref {
            declared.push(DeclaredCredential {
                consumer: format!("provider:{}", provider.provider_id),
                secret_ref: raw.clone(),
                source: SecretSource::parse(raw, &provider.provider_id).ok(),
            });
        }
    }
    if let Some(mcp) = &deployment.mcp {
        for server in &mcp.servers {
            if let Some(raw) = &server.bearer_token {
                declared.push(DeclaredCredential {
                    consumer: format!("mcp:{}", server.name),
                    secret_ref: raw.clone(),
                    source: SecretSource::parse(raw, &server.name).ok(),
                });
            }
        }
    }
    if let Some(channels) = &deployment.channels {
        if let Some(feishu) = &channels.feishu {
            for (bot_id, bot) in &feishu.bots {
                declared.push(DeclaredCredential {
                    consumer: format!("channel:feishu/{bot_id}"),
                    secret_ref: bot.app_secret_ref.clone(),
                    source: SecretSource::parse_channel(&bot.app_secret_ref, "feishu", bot_id).ok(),
                });
            }
        }
        if let Some(telegram) = &channels.telegram {
            for (bot_id, bot) in &telegram.bots {
                declared.push(DeclaredCredential {
                    consumer: format!("channel:telegram/{bot_id}"),
                    secret_ref: bot.bot_token_ref.clone(),
                    source: SecretSource::parse_channel(&bot.bot_token_ref, "telegram", bot_id)
                        .ok(),
                });
            }
        }
    }
    declared.sort_by(|left, right| {
        (&left.secret_ref, &left.consumer).cmp(&(&right.secret_ref, &right.consumer))
    });
    declared.dedup_by(|later, kept| later.secret_ref == kept.secret_ref);
    declared.sort_by(|left, right| left.consumer.cmp(&right.consumer));
    declared
}

/// `credential.put`.
pub struct CredentialPutHandler {
    shared: Arc<DaemonShared>,
    timeout: Duration,
}

impl CredentialPutHandler {
    /// A handler over the process state with the keychain bound.
    #[must_use]
    pub fn new(shared: Arc<DaemonShared>) -> Self {
        Self::with_timeout(shared, KEYCHAIN_TIMEOUT)
    }

    /// A handler whose backend call is bounded by `timeout`.
    #[must_use]
    pub fn with_timeout(shared: Arc<DaemonShared>, timeout: Duration) -> Self {
        Self { shared, timeout }
    }
}

impl Handler for CredentialPutHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            // The typed params are not `Debug`: deserialization failures are
            // replaced with a fixed error so no field can appear in a panic
            // message.
            let params: CredentialPutParams =
                serde_json::from_value(params).map_err(|_| invalid_params())?;
            let secret_ref = params.secret_ref.clone();
            let source = SecretSource::parse_managed(&params.secret_ref)
                .map_err(|error| invalid_secret_ref(&params.secret_ref, error))?;
            let store = Arc::clone(&self.shared.secrets);
            let value = SecretValue::new(params.value);
            let result = bounded(self.timeout, move || store.put(&source, value))
                .await
                .unwrap_or(Err(SecretError::Unavailable));
            result.map_err(|error| secret_error_object(&secret_ref, error))?;
            Ok(serde_json::to_value(CredentialPutView {
                secret_ref,
                state: CredentialStateView::Present,
            })
            .expect("CredentialPutView always serializes"))
        })
    }
}

/// `credential.delete`.
pub struct CredentialDeleteHandler {
    shared: Arc<DaemonShared>,
    timeout: Duration,
}

impl CredentialDeleteHandler {
    /// A handler over the process state with the keychain bound.
    #[must_use]
    pub fn new(shared: Arc<DaemonShared>) -> Self {
        Self::with_timeout(shared, KEYCHAIN_TIMEOUT)
    }

    /// A handler whose backend call is bounded by `timeout`.
    #[must_use]
    pub fn with_timeout(shared: Arc<DaemonShared>, timeout: Duration) -> Self {
        Self { shared, timeout }
    }
}

impl Handler for CredentialDeleteHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: CredentialDeleteParams =
                serde_json::from_value(params).map_err(|_| invalid_params())?;
            let secret_ref = params.secret_ref.clone();
            let source = SecretSource::parse_managed(&params.secret_ref)
                .map_err(|error| invalid_secret_ref(&params.secret_ref, error))?;
            let store = Arc::clone(&self.shared.secrets);
            // An absent entry is a successful delete: the postcondition holds.
            let result = bounded(self.timeout, move || store.delete(&source))
                .await
                .unwrap_or(Err(SecretError::Unavailable));
            let removed = match result {
                Ok(removed) => removed,
                // `NotFound` is the backend spelling of "nothing was there";
                // every other failure still errors.
                Err(SecretError::NotFound) => false,
                Err(error) => return Err(secret_error_object(&secret_ref, error)),
            };
            Ok(serde_json::to_value(CredentialDeleteView {
                secret_ref,
                removed,
            })
            .expect("CredentialDeleteView always serializes"))
        })
    }
}

/// `credential.status`.
pub struct CredentialStatusHandler {
    shared: Arc<DaemonShared>,
    timeout: Duration,
}

impl CredentialStatusHandler {
    /// A handler over the process state with the keychain bound.
    #[must_use]
    pub fn new(shared: Arc<DaemonShared>) -> Self {
        Self::with_timeout(shared, KEYCHAIN_TIMEOUT)
    }

    /// A handler whose per-entry backend call is bounded by `timeout`.
    #[must_use]
    pub fn with_timeout(shared: Arc<DaemonShared>, timeout: Duration) -> Self {
        Self { shared, timeout }
    }
}

impl Handler for CredentialStatusHandler {
    fn handle<'a>(
        &'a self,
        _params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            // The published snapshot is always readable, so this method has no
            // configuration failure; one backend failure only sets one entry's
            // `state`.
            let (snapshot, _generation) = self.shared.config.snapshot();
            let declared = declared_credentials(&snapshot);
            // Every probe runs at once, so a hung backend costs one timeout
            // overall rather than one per entry. Each result lands by index, so
            // the published order survives the concurrent completion order.
            let mut entries: Vec<Option<CredentialEntryView>> = vec![None; declared.len()];
            let mut probes = JoinSet::new();
            for (index, credential) in declared.iter().enumerate() {
                let state = match credential.source.clone() {
                    None => CredentialStateView::Corrupt,
                    Some(source) => {
                        let store = Arc::clone(&self.shared.secrets);
                        let timeout = self.timeout;
                        probes.spawn(async move {
                            let result = bounded(timeout, move || store.describe(&source)).await;
                            (index, result)
                        });
                        continue;
                    }
                };
                entries[index] = Some(CredentialEntryView {
                    secret_ref: credential.secret_ref.clone(),
                    consumer: credential.consumer.clone(),
                    state,
                });
            }
            while let Some(joined) = probes.join_next().await {
                // A panicked task leaves its slot empty; the fill below
                // reports it as a backend failure instead of aborting the
                // whole method.
                if let Ok((index, result)) = joined {
                    entries[index] = Some(CredentialEntryView {
                        secret_ref: declared[index].secret_ref.clone(),
                        consumer: declared[index].consumer.clone(),
                        state: result.map_or(CredentialStateView::Unavailable, state_word),
                    });
                }
            }
            Ok(serde_json::to_value(CredentialStatusView {
                entries: entries
                    .into_iter()
                    .enumerate()
                    .map(|(index, entry)| {
                        entry.unwrap_or_else(|| CredentialEntryView {
                            secret_ref: declared[index].secret_ref.clone(),
                            consumer: declared[index].consumer.clone(),
                            state: CredentialStateView::Backend,
                        })
                    })
                    .collect(),
            })
            .expect("CredentialStatusView always serializes"))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use rsia_extension::SecretValue;
    use rsia_provider::secret::{
        InMemorySecretStore, SecretError, SecretSource, SecretState, SecretStore,
    };
    use rsia_storage::{Overrides, PlatformEnv, SqliteIndex, resolve_with};
    use serde_json::json;
    use tokio::sync::watch;

    use crate::connection::NotificationQueue;
    use crate::log::DaemonLog;
    use crate::router::{ConnectionContext, DaemonShared, Handler, RequestMeta};

    use super::{
        CredentialDeleteHandler, CredentialPutHandler, DeclaredCredential, declared_credentials,
    };

    /// Every consumer kind in one document: two channels, one MCP server, and
    /// one provider.
    ///
    /// The loader supplies the builtin `schema`, so an authored `config.toml`
    /// must not name it, and a bot id may appear on only one platform, so the
    /// two channel consumers carry distinct bot ids.
    const DECLARED_CONFIG: &str = r#"
[[providers]]
provider_id = "main"
kind = "openai_compatible"
base_url = "https://example.test/v1"
secret_ref = "keychain:main"

[[providers.models]]
model = "m"
context_window = 1000
max_output_tokens = 100

[mcp.servers.github]
transport = "http"
url = "https://mcp.example.test"
bearer_token = "keychain:github"

[channels.feishu.work]
agent_id = "agent-a"
workspace_id = "workspace-a"
app_id = "app"
app_secret_ref = "store:channels/feishu/work"

[channels.telegram.telegram-work]
agent_id = "agent-a"
workspace_id = "workspace-a"
bot_token_ref = "keychain:channel-telegram-telegram-work"
"#;

    fn declared_from(toml: &str) -> Vec<DeclaredCredential> {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("config.toml"), toml).unwrap();
        let snapshot = rsia_core::config::load_publication(
            root.path(),
            &std::collections::BTreeMap::new(),
            None,
        )
        .unwrap();
        declared_credentials(&snapshot)
    }

    fn shared_with_secrets(secrets: Arc<dyn SecretStore>) -> Arc<DaemonShared> {
        let root = tempfile::tempdir().unwrap();
        let overrides = Overrides {
            root: Some(root.path().to_path_buf()),
            socket: None,
        };
        let paths = resolve_with(&overrides, &PlatformEnv::default()).unwrap();
        std::mem::forget(root);
        let (shutdown, _receiver) = watch::channel(false);
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(DaemonLog::open(dir.path()).unwrap());
        std::mem::forget(dir);
        Arc::new(DaemonShared {
            secrets,
            ..crate::router::test_shared(
                paths,
                Arc::new(SqliteIndex::open_in_memory().unwrap()),
                shutdown,
                log,
            )
        })
    }

    fn conn() -> ConnectionContext {
        let (outbound, _inbound) = NotificationQueue::channel();
        ConnectionContext::new(1, outbound)
    }

    #[tokio::test]
    async fn a_put_is_readable_by_the_daemon() {
        let store = Arc::new(InMemorySecretStore::new());
        let shared = shared_with_secrets(Arc::clone(&store) as Arc<dyn SecretStore>);
        let handler = CredentialPutHandler::new(shared);
        let view = handler
            .handle(
                json!({"secret_ref": "keychain:main", "value": "sk-test"}),
                &RequestMeta::default(),
                &conn(),
            )
            .await
            .unwrap();
        assert_eq!(view["state"], json!("present"));
        let source = SecretSource::Keychain {
            provider_id: "main".into(),
        };
        assert_eq!(store.get(&source).unwrap().expose(), "sk-test");
    }

    #[tokio::test]
    async fn delete_is_idempotent() {
        let store = Arc::new(InMemorySecretStore::new());
        store.insert(
            SecretSource::Keychain {
                provider_id: "main".into(),
            },
            "v",
        );
        let shared = shared_with_secrets(Arc::clone(&store) as Arc<dyn SecretStore>);
        let handler = CredentialDeleteHandler::new(shared);
        let first = handler
            .handle(
                json!({"secret_ref": "keychain:main"}),
                &RequestMeta::default(),
                &conn(),
            )
            .await
            .unwrap();
        assert_eq!(first["removed"], json!(true));
        let second = handler
            .handle(
                json!({"secret_ref": "keychain:main"}),
                &RequestMeta::default(),
                &conn(),
            )
            .await
            .unwrap();
        assert_eq!(second["removed"], json!(false));
        assert_eq!(
            store
                .get(&SecretSource::Keychain {
                    provider_id: "main".into()
                })
                .unwrap_err(),
            SecretError::NotFound
        );
    }

    /// A backend whose delete reports the entry as missing.
    struct AbsentDeleteStore;

    impl SecretStore for AbsentDeleteStore {
        fn get(&self, _source: &SecretSource) -> Result<SecretValue, SecretError> {
            Err(SecretError::NotFound)
        }

        fn put(&self, _source: &SecretSource, _value: SecretValue) -> Result<(), SecretError> {
            Err(SecretError::Backend)
        }

        fn delete(&self, _source: &SecretSource) -> Result<bool, SecretError> {
            Err(SecretError::NotFound)
        }

        fn describe(&self, _source: &SecretSource) -> Result<SecretState, SecretError> {
            Ok(SecretState::Absent)
        }
    }

    #[tokio::test]
    async fn a_missing_entry_is_a_successful_delete() {
        let shared = shared_with_secrets(Arc::new(AbsentDeleteStore) as Arc<dyn SecretStore>);
        let handler = CredentialDeleteHandler::new(shared);
        let view = handler
            .handle(
                json!({"secret_ref": "keychain:main"}),
                &RequestMeta::default(),
                &conn(),
            )
            .await
            .unwrap();
        assert_eq!(
            view,
            json!({"secret_ref": "keychain:main", "removed": false})
        );
    }

    /// A backend that blocks every write until released or 30 seconds pass.
    ///
    /// The release lets the test end without waiting for the abandoned worker
    /// thread, which keeps the timeout assertion honest about wall time.
    struct HangingStore {
        released: Mutex<bool>,
        wake: Condvar,
    }

    impl HangingStore {
        fn new() -> Self {
            Self {
                released: Mutex::new(false),
                wake: Condvar::new(),
            }
        }

        fn release(&self) {
            *self.released.lock().unwrap() = true;
            self.wake.notify_all();
        }

        fn block(&self) {
            let released = self.released.lock().unwrap();
            let _unused = self
                .wake
                .wait_timeout_while(released, Duration::from_secs(30), |released| !*released)
                .unwrap();
        }
    }

    impl SecretStore for HangingStore {
        fn get(&self, _source: &SecretSource) -> Result<SecretValue, SecretError> {
            Err(SecretError::Unavailable)
        }

        fn put(&self, _source: &SecretSource, _value: SecretValue) -> Result<(), SecretError> {
            self.block();
            Err(SecretError::Unavailable)
        }

        fn delete(&self, _source: &SecretSource) -> Result<bool, SecretError> {
            self.block();
            Err(SecretError::Unavailable)
        }

        fn describe(&self, _source: &SecretSource) -> Result<SecretState, SecretError> {
            Err(SecretError::Unavailable)
        }
    }

    #[tokio::test]
    async fn a_hung_backend_times_out_the_handler() {
        let store = Arc::new(HangingStore::new());
        let shared = shared_with_secrets(Arc::clone(&store) as Arc<dyn SecretStore>);
        let handler = CredentialPutHandler::with_timeout(shared, Duration::from_millis(50));
        let started = Instant::now();
        let error = handler
            .handle(
                json!({"secret_ref": "store:providers/main", "value": "v"}),
                &RequestMeta::default(),
                &conn(),
            )
            .await
            .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(
            error.data.unwrap()["details"]["state"],
            json!("unavailable")
        );
        store.release();
    }

    #[tokio::test]
    async fn an_invalid_reference_is_invalid_params() {
        let handler =
            CredentialPutHandler::new(shared_with_secrets(Arc::new(InMemorySecretStore::new())));
        for raw in ["vault:main", "store:../x", "store:a//b"] {
            let error = handler
                .handle(
                    json!({"secret_ref": raw, "value": "sk-should-not-appear"}),
                    &RequestMeta::default(),
                    &conn(),
                )
                .await
                .unwrap_err();
            assert_eq!(
                error.code,
                rsia_protocol::ErrorCode::InvalidParams.number(),
                "{raw}"
            );
            assert!(!error.message.contains("sk-should-not-appear"));
        }
    }

    #[test]
    fn every_declared_reference_is_listed_under_its_consumer() {
        let declared = declared_from(DECLARED_CONFIG);
        let consumers: Vec<&str> = declared
            .iter()
            .map(|credential| credential.consumer.as_str())
            .collect();
        assert_eq!(
            consumers,
            vec![
                "channel:feishu/work",
                "channel:telegram/telegram-work",
                "mcp:github",
                "provider:main",
            ]
        );
        let secret_refs: Vec<&str> = declared
            .iter()
            .map(|credential| credential.secret_ref.as_str())
            .collect();
        assert_eq!(
            secret_refs,
            vec![
                "store:channels/feishu/work",
                "keychain:channel-telegram-telegram-work",
                "keychain:github",
                "keychain:main",
            ]
        );
        assert!(
            declared
                .iter()
                .all(|credential| credential.source.is_some()),
            "every authored reference parses"
        );
    }

    #[test]
    fn a_shared_reference_is_listed_once_under_the_smallest_consumer() {
        let declared = declared_from(
            r#"
[[providers]]
provider_id = "main"
kind = "openai_compatible"
base_url = "https://example.test/v1"
secret_ref = "keychain:main"

[[providers.models]]
model = "m"
context_window = 1000
max_output_tokens = 100

[mcp.servers.main]
transport = "http"
url = "https://mcp.example.test"
bearer_token = "keychain:main"
"#,
        );
        let entries: Vec<(&str, &str)> = declared
            .iter()
            .map(|credential| (credential.consumer.as_str(), credential.secret_ref.as_str()))
            .collect();
        assert_eq!(entries, vec![("mcp:main", "keychain:main")]);
    }
}
