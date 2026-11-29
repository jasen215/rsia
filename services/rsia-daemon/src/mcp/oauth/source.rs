//! Single-flight token refresh for one OAuth-backed MCP server.
//!
//! One source owns the token record for one server. `HttpAuth::refresh` is
//! called by the HTTP transport after a 401, possibly by several in-flight
//! requests at once; the refresh lock and the attempt counter make those
//! callers coalesce onto one token-endpoint request, whether that attempt
//! succeeds or fails. The record is only replaced after the refreshed set is
//! safely in the credential store, so a failed refresh or a failed save leaves
//! the previous token in place.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rsia_extension::{SeamFuture, SecretValue};
use rsia_provider::secret::SecretScrubber;

use crate::log::DaemonLog;
use crate::mcp::http::{HttpAuth, RefreshFailure};
use crate::mcp::oauth::store::{TokenRecord, TokenStore};
use crate::mcp::oauth::{OAuthError, wire};
use crate::sync::lock;

/// The bearer-token source for one OAuth server.
///
/// Deliberately no `Debug`: the state holds access and refresh tokens.
pub(crate) struct OAuthTokenSource {
    /// The configured server name, used for logs and the credential key.
    server: String,
    /// The managed credential store.
    store: TokenStore,
    /// The client shared with the HTTP transport.
    client: reqwest::Client,
    /// Where refresh outcomes are reported.
    log: Arc<DaemonLog>,
    /// Registers every token so no log line can echo one.
    scrubber: Arc<SecretScrubber>,
    /// The current token set, or `None` when nothing is stored.
    ///
    /// The record is behind an `Arc` so readers can take a handle to the
    /// current set without copying it, and so a refresh can hold one across
    /// its network call while `token()` keeps serving the previous set. The
    /// lock is held only for a short read or replace, never across an await.
    state: Mutex<Option<Arc<TokenRecord>>>,
    /// Counts completed successful refreshes, so waiters can tell one
    /// happened.
    generation: AtomicU64,
    /// Counts completed refresh attempts, successful or not, so waiters can
    /// tell that an attempt finished while they queued for the lock.
    attempts: AtomicU64,
    /// The outcome of the most recent completed attempt: `None` for success,
    /// otherwise the failure waiters should observe. Written before
    /// `attempts` is bumped, so a waiter that sees the bump also sees the
    /// outcome.
    last_failure: Mutex<Option<RefreshFailure>>,
    /// Serializes refreshes: the first caller refreshes, the rest observe the
    /// completed attempt.
    refreshing: tokio::sync::Mutex<()>,
}

impl OAuthTokenSource {
    /// A source over `server`, seeded with the record loaded at startup.
    pub(crate) fn new(
        server: String,
        store: TokenStore,
        client: reqwest::Client,
        log: Arc<DaemonLog>,
        scrubber: Arc<SecretScrubber>,
        record: Option<TokenRecord>,
    ) -> Self {
        if let Some(record) = record.as_ref() {
            scrubber.register(&record.access);
            if let Some(refresh) = record.refresh.as_ref() {
                scrubber.register(refresh);
            }
        }
        Self {
            server,
            store,
            client,
            log,
            scrubber,
            state: Mutex::new(record.map(Arc::new)),
            generation: AtomicU64::new(0),
            attempts: AtomicU64::new(0),
            last_failure: Mutex::new(None),
            refreshing: tokio::sync::Mutex::new(()),
        }
    }

    /// The number of completed refreshes; exposed for tests and diagnostics.
    #[cfg(test)]
    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    /// Record a completed attempt: `None` when it succeeded, otherwise the
    /// failure its waiters should observe. The outcome is published before the
    /// counter is bumped so the bump makes both visible at once.
    fn finish_attempt(&self, failure: Option<RefreshFailure>) {
        *lock(&self.last_failure) = failure;
        self.attempts.fetch_add(1, Ordering::SeqCst);
    }

    /// The outcome the last completed attempt left for its waiters.
    fn last_outcome(&self) -> Result<(), RefreshFailure> {
        match *lock(&self.last_failure) {
            None => Ok(()),
            Some(failure) => Err(failure),
        }
    }

    /// Log one failed refresh, naming only the category.
    fn log_failure(&self, failure: RefreshFailure) {
        self.log.debug(&format!(
            "mcp.oauth.refresh server={} outcome=failed reason={}",
            self.server,
            failure.as_str()
        ));
    }
}

impl HttpAuth for OAuthTokenSource {
    fn is_oauth(&self) -> bool {
        true
    }

    fn token(&self) -> Option<Arc<SecretValue>> {
        // Clone the `Arc`, never the `TokenRecord` or its `SecretValue`, so the
        // lock is released before the new value is built.
        let record = {
            let state = lock(&self.state);
            Arc::clone(state.as_ref()?)
        };
        Some(Arc::new(SecretValue::new(record.access.expose())))
    }

    fn refresh<'a>(&'a self) -> SeamFuture<'a, Result<(), RefreshFailure>> {
        Box::pin(async move {
            let attempts = self.attempts.load(Ordering::SeqCst);
            // The lock is taken before the attempt check: concurrent callers
            // queue here, the first one refreshes, and the rest then see the
            // advanced attempt count and reuse its outcome, success or
            // failure, without sending anything.
            let _refreshing = self.refreshing.lock().await;
            if self.attempts.load(Ordering::SeqCst) != attempts {
                return self.last_outcome();
            }

            // Clone the `Arc` under a short lock and release it before the
            // network call. The state keeps serving the old record, so a
            // concurrent `token()` still yields a usable bearer token and a
            // dropped refresh future cannot empty the in-memory state.
            let record = {
                let state = lock(&self.state);
                match state.as_ref() {
                    Some(record) => Arc::clone(record),
                    None => {
                        drop(state);
                        self.log_failure(RefreshFailure::NoToken);
                        self.finish_attempt(Some(RefreshFailure::NoToken));
                        return Err(RefreshFailure::NoToken);
                    }
                }
            };

            match wire::refresh(&self.client, record.as_ref()).await {
                Ok(refreshed) => {
                    // Persist first. A token that cannot be written must not
                    // become the in-memory truth, or it would be lost on
                    // restart while still being served.
                    if self.store.save(&self.server, &refreshed).await.is_err() {
                        self.log_failure(RefreshFailure::Persist);
                        self.finish_attempt(Some(RefreshFailure::Persist));
                        return Err(RefreshFailure::Persist);
                    }
                    // Register before publishing so no reader can hold a
                    // token the scrubber does not know.
                    self.scrubber.register(&refreshed.access);
                    if let Some(refresh) = refreshed.refresh.as_ref() {
                        self.scrubber.register(refresh);
                    }
                    let fingerprint = refreshed.fingerprint();
                    *lock(&self.state) = Some(Arc::new(refreshed));
                    self.generation.fetch_add(1, Ordering::SeqCst);
                    self.finish_attempt(None);
                    self.log.debug(&format!(
                        "mcp.oauth.refresh server={} outcome=ok fingerprint={fingerprint}",
                        self.server
                    ));
                    Ok(())
                }
                Err(error) => {
                    // The failed attempt changed nothing; the old record is
                    // still published.
                    let failure = match error {
                        OAuthError::Rejected => RefreshFailure::Rejected,
                        OAuthError::Transport => RefreshFailure::Transport,
                        // An unusable or oversized answer is a rejected grant
                        // from the caller's point of view.
                        _ => RefreshFailure::Rejected,
                    };
                    self.log_failure(failure);
                    self.finish_attempt(Some(failure));
                    Err(failure)
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rsia_provider::secret::InMemorySecretStore;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    /// The canned token-endpoint status and body.
    struct Stub {
        base: String,
        requests: Arc<Mutex<usize>>,
    }

    impl Stub {
        async fn start(status: u16, body: Vec<u8>) -> Self {
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("a loopback listener");
            let port = listener.local_addr().expect("a bound address").port();
            let requests = Arc::new(Mutex::new(0usize));
            let recorded = Arc::clone(&requests);
            let body = body.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let recorded = Arc::clone(&recorded);
                    let body = body.clone();
                    tokio::spawn(async move {
                        if drain_request(&mut stream).await.is_none() {
                            return;
                        }
                        *recorded
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) += 1;
                        // Hold the answer briefly so the concurrent callers
                        // genuinely overlap on the refresh lock.
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        write_response(&mut stream, status, &body).await;
                        let _ = stream.shutdown().await;
                    });
                }
            });
            Self {
                base: format!("http://127.0.0.1:{port}"),
                requests,
            }
        }

        fn requests(&self) -> usize {
            *self
                .requests
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }
    }

    /// Read and discard one request; `None` when the peer closed first.
    async fn drain_request(stream: &mut tokio::net::TcpStream) -> Option<()> {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 8192];
        let head_end = loop {
            let read = stream.read(&mut chunk).await.ok()?;
            if read == 0 {
                return None;
            }
            buffer.extend_from_slice(&chunk[..read]);
            if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                break position + 4;
            }
        };
        let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
        let length = head
            .split("\r\n")
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
            .and_then(|(_, value)| value.trim().parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = buffer[head_end..].to_vec();
        while body.len() < length {
            let read = stream.read(&mut chunk).await.ok()?;
            if read == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..read]);
        }
        Some(())
    }

    /// A token endpoint that accepts one request, signals that it has received
    /// it, and holds the answer until the test releases it.
    struct HoldingStub {
        base: String,
        requests: Arc<Mutex<usize>>,
        received: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    impl HoldingStub {
        async fn start(body: Vec<u8>) -> Self {
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("a loopback listener");
            let port = listener.local_addr().expect("a bound address").port();
            let requests = Arc::new(Mutex::new(0usize));
            let received = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            let recorded = Arc::clone(&requests);
            let notify_received = Arc::clone(&received);
            let notified_release = Arc::clone(&release);
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let recorded = Arc::clone(&recorded);
                    let notify_received = Arc::clone(&notify_received);
                    let notified_release = Arc::clone(&notified_release);
                    let body = body.clone();
                    tokio::spawn(async move {
                        if drain_request(&mut stream).await.is_none() {
                            return;
                        }
                        *lock(&recorded) += 1;
                        notify_received.notify_one();
                        // Hold the answer until the test has inspected the
                        // published state.
                        notified_release.notified().await;
                        write_response(&mut stream, 200, &body).await;
                        let _ = stream.shutdown().await;
                    });
                }
            });
            Self {
                base: format!("http://127.0.0.1:{port}"),
                requests,
                received,
                release,
            }
        }

        fn requests(&self) -> usize {
            *lock(&self.requests)
        }
    }

    async fn write_response(stream: &mut tokio::net::TcpStream, status: u16, body: &[u8]) {
        let head = format!(
            "HTTP/1.1 {status} Status\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(body).await;
        let _ = stream.flush().await;
    }

    fn test_client() -> reqwest::Client {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .unwrap()
    }

    fn test_log(root: &std::path::Path) -> Arc<DaemonLog> {
        Arc::new(DaemonLog::open(&root.join("logs")).expect("a daemon log"))
    }

    fn record_for(base: &str) -> TokenRecord {
        TokenRecord {
            access: SecretValue::new("access-1"),
            refresh: Some(SecretValue::new("refresh-1")),
            expires_at: None,
            token_endpoint: format!("{base}/token"),
            client_id: "client-1".to_owned(),
            resource: "https://mcp.example.com".to_owned(),
            scopes: vec!["read".to_owned()],
        }
    }

    async fn source_for(record: Option<TokenRecord>) -> (OAuthTokenSource, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = TokenStore::new(Arc::new(InMemorySecretStore::new()));
        if let Some(record) = record.as_ref() {
            store.save("github", record).await.unwrap();
        }
        let source = OAuthTokenSource::new(
            "github".to_owned(),
            store,
            test_client(),
            test_log(dir.path()),
            Arc::new(SecretScrubber::new()),
            record,
        );
        (source, dir)
    }

    #[tokio::test]
    async fn three_concurrent_refreshes_send_one_request() {
        let stub = Stub::start(
            200,
            serde_json::to_vec(&json!({
                "access_token": "access-2",
                "refresh_token": "refresh-2",
                "expires_in": 3600,
                "scope": "read",
            }))
            .unwrap(),
        )
        .await;
        let record = record_for(&stub.base);
        let (source, _dir) = source_for(Some(record)).await;

        let (first, second, third) =
            tokio::join!(source.refresh(), source.refresh(), source.refresh());

        assert!(first.is_ok(), "first refresh");
        assert!(second.is_ok(), "second refresh");
        assert!(third.is_ok(), "third refresh");
        assert_eq!(stub.requests(), 1, "one token-endpoint request");
        assert_eq!(source.generation(), 1, "one completed refresh");
        assert_eq!(
            source.token().expect("a token").expose(),
            "access-2",
            "the refreshed access token"
        );
    }

    #[tokio::test]
    async fn a_second_wave_after_a_success_refreshes_once_more() {
        let stub = Stub::start(
            200,
            serde_json::to_vec(&json!({
                "access_token": "access-2",
                "refresh_token": "refresh-2",
                "expires_in": 3600,
                "scope": "read",
            }))
            .unwrap(),
        )
        .await;
        let record = record_for(&stub.base);
        let (source, _dir) = source_for(Some(record)).await;

        let (first, second, third) =
            tokio::join!(source.refresh(), source.refresh(), source.refresh());
        assert!(first.is_ok(), "first refresh of the first wave");
        assert!(second.is_ok(), "second refresh of the first wave");
        assert!(third.is_ok(), "third refresh of the first wave");
        assert_eq!(stub.requests(), 1, "one token-endpoint request, first wave");
        assert_eq!(source.generation(), 1, "one completed refresh, first wave");

        // A fresh batch of 401s must not reuse the earlier attempt; their
        // captured attempt count matches the current one, so they refresh
        // again, and coalesce onto exactly one more token request.
        let (fourth, fifth, sixth) =
            tokio::join!(source.refresh(), source.refresh(), source.refresh());
        assert!(fourth.is_ok(), "first refresh of the second wave");
        assert!(fifth.is_ok(), "second refresh of the second wave");
        assert!(sixth.is_ok(), "third refresh of the second wave");
        assert_eq!(
            stub.requests(),
            2,
            "exactly one more token-endpoint request, second wave"
        );
        assert_eq!(
            source.generation(),
            2,
            "the second wave completed exactly one refresh"
        );
    }

    #[tokio::test]
    async fn concurrent_refresh_failures_coalesce_onto_one_request() {
        let stub = Stub::start(
            400,
            serde_json::to_vec(&json!({
                "error": "invalid_grant",
            }))
            .unwrap(),
        )
        .await;
        let record = record_for(&stub.base);
        let (source, _dir) = source_for(Some(record)).await;

        let (first, second, third) =
            tokio::join!(source.refresh(), source.refresh(), source.refresh());

        assert_eq!(first, Err(RefreshFailure::Rejected));
        assert_eq!(second, Err(RefreshFailure::Rejected));
        assert_eq!(
            third,
            Err(RefreshFailure::Rejected),
            "every waiter observes the same failure"
        );
        assert_eq!(
            stub.requests(),
            1,
            "one token-endpoint request despite three failures"
        );
        assert_eq!(source.generation(), 0, "no successful refresh");
        assert_eq!(
            source.token().expect("the old token").expose(),
            "access-1",
            "the previous access token survives the failed wave"
        );
    }

    #[tokio::test]
    async fn a_refresh_failure_keeps_the_old_access_token() {
        let stub = Stub::start(
            400,
            serde_json::to_vec(&json!({
                "error": "invalid_grant",
            }))
            .unwrap(),
        )
        .await;
        let record = record_for(&stub.base);
        let (source, _dir) = source_for(Some(record)).await;

        assert_eq!(source.refresh().await, Err(RefreshFailure::Rejected));
        assert_eq!(stub.requests(), 1, "one token-endpoint request");
        assert_eq!(
            source.token().expect("the old token").expose(),
            "access-1",
            "the previous access token survives a rejected refresh"
        );
        assert_eq!(source.generation(), 0);
    }

    #[tokio::test]
    async fn a_missing_record_is_no_token() {
        let stub = Stub::start(200, Vec::new()).await;
        let (source, _dir) = source_for(None).await;

        assert_eq!(source.refresh().await, Err(RefreshFailure::NoToken));
        assert!(source.token().is_none());
        assert_eq!(stub.requests(), 0, "nothing to send");
        assert_eq!(source.generation(), 0);
    }

    #[tokio::test]
    async fn the_old_token_stays_readable_during_a_refresh() {
        let stub = HoldingStub::start(
            serde_json::to_vec(&json!({
                "access_token": "access-2",
                "refresh_token": "refresh-2",
                "expires_in": 3600,
                "scope": "read",
            }))
            .unwrap(),
        )
        .await;
        let (source, _dir) = source_for(Some(record_for(&stub.base))).await;
        let source = Arc::new(source);
        let refreshing = {
            let source = Arc::clone(&source);
            tokio::spawn(async move { source.refresh().await })
        };

        // Wait until the token endpoint has the request, so the refresh is
        // genuinely in flight and parked on the network call. The timeout keeps
        // a regression from hanging the suite.
        tokio::time::timeout(Duration::from_secs(5), stub.received.notified())
            .await
            .expect("the token endpoint received the request");
        assert_eq!(stub.requests(), 1, "the token endpoint has the request");
        assert_eq!(
            source
                .token()
                .expect("the old token is still served during the refresh")
                .expose(),
            "access-1",
            "a concurrent request still gets the old access token"
        );
        assert_eq!(source.generation(), 0, "the refresh has not completed");

        stub.release.notify_one();
        refreshing
            .await
            .expect("the refresh task completes")
            .expect("a successful refresh");
        assert_eq!(
            source.token().expect("the new token").expose(),
            "access-2",
            "the refreshed access token replaces the old one"
        );
        assert_eq!(source.generation(), 1, "one completed refresh");
    }
}
