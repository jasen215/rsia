#![allow(dead_code, unused_imports)]
//! `credential.status` at the method layer (spec 33.6 §3.1 rules 3, 4, 6).
//!
//! The status view lists every reference the published configuration declares,
//! never a value, and one backend failure never fails the method.

use crate::support;

use std::collections::BTreeMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use rsia_daemon::credential::CredentialStatusHandler;
use rsia_daemon::{DaemonShared, Router};
use rsia_extension::Provider;
use rsia_provider::secret::{
    InMemorySecretStore, SecretError, SecretSource, SecretState, SecretStore,
};
use rsia_testkit::ScriptedProvider;
use serde_json::json;
use support::method_fixture::Fixture;

/// One provider with a `keychain:` reference and one remote MCP server.
const CONFIG: &str = r#"
[model]
default_provider = "main"
default_model = "m"

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"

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
"#;

fn providers() -> BTreeMap<String, Arc<dyn Provider>> {
    BTreeMap::from([(
        "main".to_string(),
        Arc::new(ScriptedProvider::new(Vec::new())) as Arc<dyn Provider>,
    )])
}

fn fixture() -> Fixture {
    Fixture::new_routed(CONFIG, providers())
}

/// One provider and three remote MCP servers, so four declared refs can be
/// made to hang.
const FOUR_HANGS_CONFIG: &str = r#"
[model]
default_provider = "main"
default_model = "m"

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"

[[providers]]
provider_id = "main"
kind = "openai_compatible"
base_url = "https://example.test/v1"
secret_ref = "keychain:main"

[[providers.models]]
model = "m"
context_window = 1000
max_output_tokens = 100

[mcp.servers.one]
transport = "http"
url = "https://one.example.test"
bearer_token = "keychain:one"

[mcp.servers.two]
transport = "http"
url = "https://two.example.test"
bearer_token = "keychain:two"

[mcp.servers.three]
transport = "http"
url = "https://three.example.test"
bearer_token = "keychain:three"
"#;

/// The fixture's published state with `secrets` swapped in.
///
/// `Fixture::shared` builds a fresh `DaemonShared`, so the unwrap cannot meet
/// another owner.
fn shared_with_secrets(fixture: &Fixture, secrets: Arc<dyn SecretStore>) -> Arc<DaemonShared> {
    let mut shared = Arc::try_unwrap(fixture.shared(false))
        .unwrap_or_else(|_| unreachable!("Fixture::shared returns a fresh state"));
    shared.secrets = secrets;
    Arc::new(shared)
}

#[tokio::test]
async fn status_lists_every_declared_consumer_with_its_state() {
    let fixture = fixture();
    fixture.insert_secret(
        SecretSource::Keychain {
            provider_id: "main".into(),
        },
        "sk-33-6-value",
    );
    let router = Router::from_catalog(fixture.shared(false));

    let view = router
        .dispatch("credential.status", json!({}), &fixture.conn())
        .await
        .expect("credential.status is served");

    let entries = view["entries"].as_array().expect("entries is an array");
    assert_eq!(entries.len(), 2, "{view}");
    for entry in entries {
        assert!(entry["secret_ref"].is_string(), "{entry}");
        assert!(entry["consumer"].is_string(), "{entry}");
        assert!(entry["state"].is_string(), "{entry}");
    }
    assert_eq!(
        entries[0],
        json!({"secret_ref": "keychain:github", "consumer": "mcp:github", "state": "absent"})
    );
    assert_eq!(
        entries[1],
        json!({"secret_ref": "keychain:main", "consumer": "provider:main", "state": "present"})
    );
    assert!(!view.to_string().contains("sk-33-6-value"));
}

/// A backend whose writes are refused, so a failed put still produces an error.
struct DeniedPutStore {
    inner: InMemorySecretStore,
}

impl DeniedPutStore {
    fn new() -> Self {
        Self {
            inner: InMemorySecretStore::new(),
        }
    }
}

impl SecretStore for DeniedPutStore {
    fn get(&self, source: &SecretSource) -> Result<rsia_extension::SecretValue, SecretError> {
        self.inner.get(source)
    }

    fn put(
        &self,
        _source: &SecretSource,
        _value: rsia_extension::SecretValue,
    ) -> Result<(), SecretError> {
        Err(SecretError::Denied)
    }

    fn delete(&self, source: &SecretSource) -> Result<bool, SecretError> {
        self.inner.delete(source)
    }

    fn describe(&self, source: &SecretSource) -> Result<SecretState, SecretError> {
        self.inner.describe(source)
    }
}

#[tokio::test]
async fn the_value_never_leaves_the_backend() {
    let fixture = fixture();
    let shared = shared_with_secrets(
        &fixture,
        Arc::new(DeniedPutStore::new()) as Arc<dyn SecretStore>,
    );
    let router = Router::from_catalog(shared);
    let conn = fixture.conn();

    let _ = router
        .dispatch(
            "credential.put",
            json!({"secret_ref": "keychain:main", "value": "sk-33-6-value"}),
            &conn,
        )
        .await;
    let status = router
        .dispatch("credential.status", json!({}), &conn)
        .await
        .expect("credential.status is served");
    let failure = router
        .dispatch(
            "credential.put",
            json!({"secret_ref": "keychain:main", "value": "sk-33-6-value"}),
            &conn,
        )
        .await
        .expect_err("the backend refuses the value");

    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.runtime.log.path()).unwrap_or_default();
    let details = failure.data.clone().unwrap_or_default();
    assert!(!log.contains("sk-33-6-value"), "the log stays clean");
    assert!(!status.to_string().contains("sk-33-6-value"));
    assert!(!failure.message.contains("sk-33-6-value"));
    assert!(!details.to_string().contains("sk-33-6-value"));
}

/// A backend whose `describe` blocks for some providers until released.
struct HangingDescribeStore {
    inner: InMemorySecretStore,
    blocked: Vec<String>,
    released: Mutex<bool>,
    wake: Condvar,
    /// When each `describe` call entered, so a test can prove dispatch overlap.
    started: Arc<Mutex<Vec<Instant>>>,
}

impl HangingDescribeStore {
    fn new(blocked: &[&str]) -> Self {
        Self {
            inner: InMemorySecretStore::new(),
            blocked: blocked.iter().map(|name| (*name).to_owned()).collect(),
            released: Mutex::new(false),
            wake: Condvar::new(),
            started: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// The entry time of every `describe` call seen so far.
    fn starts(&self) -> Vec<Instant> {
        self.started.lock().unwrap().clone()
    }

    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.wake.notify_all();
    }
}

impl SecretStore for HangingDescribeStore {
    fn get(&self, source: &SecretSource) -> Result<rsia_extension::SecretValue, SecretError> {
        self.inner.get(source)
    }

    fn put(
        &self,
        source: &SecretSource,
        value: rsia_extension::SecretValue,
    ) -> Result<(), SecretError> {
        self.inner.put(source, value)
    }

    fn delete(&self, source: &SecretSource) -> Result<bool, SecretError> {
        self.inner.delete(source)
    }

    fn describe(&self, source: &SecretSource) -> Result<SecretState, SecretError> {
        self.started.lock().unwrap().push(Instant::now());
        if let SecretSource::Keychain { provider_id } = source
            && self.blocked.contains(provider_id)
        {
            let released = self.released.lock().unwrap();
            let _unused = self
                .wake
                .wait_timeout_while(released, Duration::from_secs(30), |released| !*released)
                .unwrap();
            return Ok(SecretState::Absent);
        }
        Ok(SecretState::Present)
    }
}

#[tokio::test]
async fn a_hung_status_times_out_one_entry() {
    let fixture = fixture();
    let store = Arc::new(HangingDescribeStore::new(&["main"]));
    let shared = shared_with_secrets(&fixture, Arc::clone(&store) as Arc<dyn SecretStore>);
    let mut router = Router::from_catalog(Arc::clone(&shared));
    router.register(
        "credential.status",
        Arc::new(CredentialStatusHandler::with_timeout(
            Arc::clone(&shared),
            Duration::from_millis(50),
        )),
    );

    let started = Instant::now();
    let view = router
        .dispatch("credential.status", json!({}), &fixture.conn())
        .await
        .expect("one hung backend does not fail the method");
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(
        view,
        json!({"entries": [
            {"secret_ref": "keychain:github", "consumer": "mcp:github", "state": "present"},
            {"secret_ref": "keychain:main", "consumer": "provider:main", "state": "unavailable"},
        ]})
    );
    store.release();
}

#[tokio::test]
async fn four_hung_status_probes_share_one_timeout() {
    let fixture = Fixture::new_routed(FOUR_HANGS_CONFIG, providers());
    let store = Arc::new(HangingDescribeStore::new(&["main", "one", "two", "three"]));
    let shared = shared_with_secrets(&fixture, Arc::clone(&store) as Arc<dyn SecretStore>);
    let mut router = Router::from_catalog(Arc::clone(&shared));
    router.register(
        "credential.status",
        Arc::new(CredentialStatusHandler::with_timeout(
            Arc::clone(&shared),
            Duration::from_millis(100),
        )),
    );

    let started = Instant::now();
    let view = router
        .dispatch("credential.status", json!({}), &fixture.conn())
        .await
        .expect("no hung probe fails the method");
    assert!(started.elapsed() < Duration::from_secs(1));

    let starts = store.starts();
    assert_eq!(starts.len(), 4, "every probe reached the backend");
    let earliest = starts.iter().min().expect("four entry times");
    let latest = starts.iter().max().expect("four entry times");
    let span = latest.duration_since(*earliest);
    // Concurrent dispatch enters all four probes within a few milliseconds. A
    // serial handler burns one full timeout per probe, so its span is at least
    // 300 ms; parked timed-out threads cannot shrink that.
    assert!(
        span < Duration::from_millis(100),
        "all probes entered within one timeout, got {span:?}"
    );

    assert_eq!(
        view,
        json!({"entries": [
            {"secret_ref": "keychain:one", "consumer": "mcp:one", "state": "unavailable"},
            {"secret_ref": "keychain:three", "consumer": "mcp:three", "state": "unavailable"},
            {"secret_ref": "keychain:two", "consumer": "mcp:two", "state": "unavailable"},
            {"secret_ref": "keychain:main", "consumer": "provider:main", "state": "unavailable"},
        ]})
    );
    store.release();
}
