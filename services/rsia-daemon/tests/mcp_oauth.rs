#![allow(dead_code, unused_imports)]
//! Acceptance for MCP OAuth: AC-1 through AC-10.
//!
//! Every scenario drives the public `McpHost` against the fake authorization
//! server in `tests/support/oauth_mcp.rs`. The fixture binds loopback TCP, so
//! this suite runs outside the network-denied wrapper (see the `justfile`).

#![cfg(unix)]

#[path = "support/mcp_host.rs"]
mod host_fixture;
#[path = "support/oauth_mcp.rs"]
mod oauth_mcp;

use std::collections::BTreeMap;
use std::sync::Arc;

use rsia_daemon::McpHost;
use rsia_extension::ToolError;
use rsia_protocol::McpServerState;
use rsia_provider::secret::{InMemorySecretStore, SecretSource, SecretStore};
use serde_json::{Value, json};

use host_fixture::{
    STATIC_TOKEN, daemon_log_path, host_with, http_server, invoke, required_status_row,
    static_token_secrets, wait_for_path_log, wait_state, with_static_token,
};
use oauth_mcp::{FakeOAuthServer, Request, body_method};

/// Parse an authorization URL's query into a map.
fn query_of(url: &str) -> BTreeMap<String, String> {
    reqwest::Url::parse(url)
        .expect("a valid URL")
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect()
}

/// Complete one manual login and return its observable outcome.
async fn login_manual(
    host: &Arc<McpHost>,
    name: &str,
    oauth: &FakeOAuthServer,
) -> (McpServerState, usize, Option<String>) {
    let start = host
        .login_start(name, true)
        .await
        .expect("a started manual login");
    assert!(start.manual, "manual mode never binds a listener");
    let callback = oauth.open_authorize(&start.authorization_url).await;
    let outcome = host
        .login_complete(name, &start.login_id, &callback)
        .await
        .expect("a completed login");
    (outcome.state, outcome.tool_count, outcome.error)
}

/// How many `tools/call` requests reached the fixture.
fn tool_calls(oauth: &FakeOAuthServer) -> usize {
    oauth
        .requests()
        .iter()
        .filter(|request| body_method(&request.body) == Some("tools/call"))
        .count()
}

/// The bearer header of every recorded request to `path`.
fn bearers_for<'a>(requests: &'a [Request], path: &str) -> Vec<Option<&'a str>> {
    requests
        .iter()
        .filter(|request| request.path.starts_with(path))
        .map(|request| request.headers.get("authorization").map(String::as_str))
        .collect()
}

/// A plain GET with no redirect following.
async fn get(url: &str) -> Result<(u16, String), String> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .map_err(|error| error.to_string())?;
    match client.get(url).send().await {
        Ok(response) => {
            let status = response.status().as_u16();
            let body = response.text().await.unwrap_or_default();
            Ok((status, body))
        }
        Err(error) => Err(error.to_string()),
    }
}

/// AC-1 and AC-9: a manual login discovers, registers, exchanges PKCE, and
/// replays the server.
#[tokio::test]
async fn ac1_ac9_a_manual_login_completes_and_replays() {
    let oauth = FakeOAuthServer::start().await;
    let (temp, host) = host_with(
        vec![http_server("remote", &oauth.mcp_url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_state(&host, "remote", McpServerState::AuthRequired).await;
    assert!(host.ready_specs().is_empty());

    let start = host
        .login_start("remote", true)
        .await
        .expect("a manual login starts");
    assert!(start.manual, "manual mode reports a pasted callback");
    let params = query_of(&start.authorization_url);
    assert_eq!(
        params.get("response_type").map(String::as_str),
        Some("code")
    );
    assert_eq!(
        params.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert_eq!(
        params.get("resource").map(String::as_str),
        Some(oauth.mcp_url().as_str()),
        "the authorization request carries the discovered resource"
    );
    assert_eq!(
        params.get("scope").map(String::as_str),
        Some("read write"),
        "the authorization request carries the advertised scopes"
    );

    let callback = oauth.open_authorize(&start.authorization_url).await;
    let outcome = host
        .login_complete("remote", &start.login_id, &callback)
        .await
        .expect("the token exchange completes the login");
    assert_eq!(outcome.state, McpServerState::Ready);
    assert_eq!(outcome.tool_count, 3);
    assert_eq!(outcome.error, None);
    assert_eq!(host.ready_specs().len(), 3);
    assert_eq!(oauth.registration_requests(), 1);

    let result = invoke(&host, "mcp.remote.echo", json!({"text": "hi"}))
        .await
        .expect("a tool result");
    assert!(!result.is_error, "{}", result.output);
    assert_eq!(result.output, "ok");
    assert_eq!(
        oauth.last_access_token().as_deref(),
        Some(
            bearers_for(&oauth.requests(), "/mcp")
                .last()
                .and_then(|bearer| bearer.and_then(|value| value.strip_prefix("Bearer ")))
                .expect("the call carried the bearer token")
        ),
        "the call used the issued access token"
    );

    wait_for_path_log(
        &daemon_log_path(&temp),
        "mcp.oauth.login server=remote outcome=ok",
    );
    host.shutdown().await;
}

/// AC-2: one expired token refreshes once and retries exactly once.
#[tokio::test]
async fn ac2_a_401_refreshes_once_and_retries_exactly_once() {
    let oauth = FakeOAuthServer::start().await;
    let (_temp, host) = host_with(
        vec![http_server("remote", &oauth.mcp_url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    let (state, tools, error) = login_manual(&host, "remote", &oauth).await;
    assert_eq!((state, tools, error), (McpServerState::Ready, 3, None));

    oauth.set_access_token("expired-access");
    let before = oauth.token_requests();
    let result = invoke(&host, "mcp.remote.echo", json!({}))
        .await
        .expect("a tool result");
    assert!(!result.is_error, "{}", result.output);
    assert_eq!(result.output, "ok");
    assert_eq!(
        oauth.token_requests(),
        before + 1,
        "exactly one refresh request"
    );
    assert_eq!(tool_calls(&oauth), 2, "the call and its one retry");
    assert_ne!(oauth.last_access_token().as_deref(), Some("expired-access"));
    assert_eq!(
        required_status_row(&host, "remote").state,
        McpServerState::Ready,
        "a successful refresh keeps the server ready"
    );
    host.shutdown().await;
}

/// AC-3: three concurrent 401s coalesce onto one refresh and adopt the
/// rotated token.
#[tokio::test]
async fn ac3_three_concurrent_401s_refresh_once_and_adopt_the_rotation() {
    let oauth = FakeOAuthServer::start().await;
    let (_temp, host) = host_with(
        vec![http_server("remote", &oauth.mcp_url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    let (state, tools, error) = login_manual(&host, "remote", &oauth).await;
    assert_eq!((state, tools, error), (McpServerState::Ready, 3, None));

    oauth.set_access_token("expired-access");
    let before = oauth.token_requests();
    let (first, second, third) = tokio::join!(
        invoke(&host, "mcp.remote.echo", json!({"n": 1})),
        invoke(&host, "mcp.remote.echo", json!({"n": 2})),
        invoke(&host, "mcp.remote.echo", json!({"n": 3})),
    );
    for result in [first, second, third] {
        let result = result.expect("a tool result");
        assert!(!result.is_error, "{}", result.output);
        assert_eq!(result.output, "ok");
    }
    assert_eq!(
        oauth.token_requests(),
        before + 1,
        "three concurrent 401s refresh once"
    );
    assert_eq!(tool_calls(&oauth), 6, "three calls and three retries");

    let rotated = oauth
        .last_access_token()
        .expect("the fixture rotated the token");
    assert_ne!(rotated, "expired-access");
    let requests = oauth.requests();
    assert_eq!(
        bearers_for(&requests, "/mcp")
            .last()
            .and_then(|bearer| *bearer),
        Some(format!("Bearer {rotated}").as_str()),
        "the retried call carried the rotated token"
    );

    let after = oauth.token_requests();
    let result = invoke(&host, "mcp.remote.echo", json!({}))
        .await
        .expect("a later tool result");
    assert!(!result.is_error, "{}", result.output);
    assert_eq!(
        oauth.token_requests(),
        after,
        "the adopted token needs no further refresh"
    );
    host.shutdown().await;
}

/// AC-4: a revoked refresh token marks the server `auth_required` and hides
/// its tools.
#[tokio::test]
async fn ac4_a_revoked_refresh_token_becomes_auth_required_and_hides_tools() {
    let oauth = FakeOAuthServer::start().await;
    let (temp, host) = host_with(
        vec![http_server("remote", &oauth.mcp_url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    let (state, tools, error) = login_manual(&host, "remote", &oauth).await;
    assert_eq!((state, tools, error), (McpServerState::Ready, 3, None));

    oauth.set_access_token("expired-access");
    oauth.set_refresh_fails(true);
    let before = oauth.token_requests();
    let result = invoke(&host, "mcp.remote.echo", json!({})).await;
    assert!(
        matches!(result, Err(ToolError::Degraded)),
        "a failed refresh degrades the call"
    );
    assert_eq!(
        oauth.token_requests(),
        before + 1,
        "the refresh was attempted once"
    );

    let row = wait_state(&host, "remote", McpServerState::AuthRequired).await;
    assert_eq!(row.tool_count, 3, "the frozen tool count is retained");
    assert!(
        row.error
            .as_deref()
            .is_some_and(|error| error.contains("rsia mcp login remote")),
        "the error names the login command: {:?}",
        row.error
    );
    assert!(host.ready_specs().is_empty(), "no tools are listed");
    wait_for_path_log(
        &daemon_log_path(&temp),
        "mcp.auth_required server=remote transport=http reason=call",
    );
    host.shutdown().await;
}

/// AC-5: no token text reaches the log or `security.status`, and the bundle is
/// written nowhere except the managed store.
#[tokio::test]
async fn ac5_no_token_text_reaches_the_log_or_status() {
    let oauth = FakeOAuthServer::start().await;
    let secrets = Arc::new(InMemorySecretStore::new());
    let (temp, host) = host_with(
        vec![http_server("remote", &oauth.mcp_url())],
        Arc::clone(&secrets) as Arc<dyn SecretStore>,
    );
    host.clone().start().await;
    let (state, tools, error) = login_manual(&host, "remote", &oauth).await;
    assert_eq!((state, tools, error), (McpServerState::Ready, 3, None));

    let stored = secrets
        .get(&SecretSource::Store {
            entry_id: "mcp/remote".into(),
        })
        .expect("the bundle is stored");
    let bundle: Value = serde_json::from_str(stored.expose()).expect("the bundle is JSON");
    assert_eq!(bundle["version"], 1);
    let access = bundle["access_token"]
        .as_str()
        .expect("the access token")
        .to_owned();
    let refresh = bundle["refresh_token"]
        .as_str()
        .expect("the refresh token")
        .to_owned();
    assert_eq!(oauth.last_access_token().as_deref(), Some(access.as_str()));
    assert!(!temp.path().join("credentials/mcp-tokens.json").exists());

    let log = wait_for_path_log(
        &daemon_log_path(&temp),
        "mcp.oauth.login server=remote outcome=ok",
    );
    let status = serde_json::to_string(&json!({"mcp": host.status_view()}))
        .expect("the security.status MCP section serializes");
    for (name, token) in [("access", &access), ("refresh", &refresh)] {
        assert!(
            !log.contains(token.as_str()),
            "the {name} token leaked into the daemon log"
        );
        assert!(
            !status.contains(token.as_str()),
            "the {name} token leaked into security.status"
        );
    }
    host.shutdown().await;
}

/// AC-6: the loopback listener answers exactly one callback and rejects a
/// foreign `state`.
#[tokio::test]
async fn ac6_the_listener_answers_one_callback_and_closes() {
    let oauth = FakeOAuthServer::start().await;
    let (_temp, host) = host_with(
        vec![http_server("remote", &oauth.mcp_url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_state(&host, "remote", McpServerState::AuthRequired).await;

    // A callback with a foreign state is answered 400 and ends the login.
    let mismatched = host
        .login_start("remote", false)
        .await
        .expect("a browser login starts");
    assert!(!mismatched.manual, "browser mode binds a loopback port");
    let redirect_uri = query_of(&mismatched.authorization_url)
        .remove("redirect_uri")
        .expect("a redirect URI");
    let callback = format!("{redirect_uri}?code=abc&state=foreign");
    let (outcome, response) = tokio::join!(
        host.login_wait("remote", &mismatched.login_id),
        get(&callback),
    );
    let (status, _) = response.expect("the listener answers");
    assert_eq!(status, 400, "a foreign state is rejected");
    assert_eq!(outcome.state, McpServerState::AuthRequired);
    assert_eq!(
        outcome.error.as_deref(),
        Some("callback URL is invalid or does not match this login")
    );
    assert!(host.ready_specs().is_empty());

    // A matching callback completes the login, and the listener then closes.
    let start = host
        .login_start("remote", false)
        .await
        .expect("a second browser login starts");
    let callback = oauth.open_authorize(&start.authorization_url).await;
    let (outcome, response) =
        tokio::join!(host.login_wait("remote", &start.login_id), get(&callback),);
    let (status, body) = response.expect("the listener answers");
    assert_eq!(status, 200, "a matching state is accepted: {body}");
    assert_eq!(outcome.state, McpServerState::Ready);
    assert_eq!(outcome.tool_count, 3);
    assert_eq!(host.ready_specs().len(), 3);

    let second = get(&callback).await;
    assert!(
        second.is_err(),
        "the listener answered one callback and closed: {second:?}"
    );
    host.shutdown().await;
}

/// AC-7: a static bearer server never enters the OAuth flow.
#[tokio::test]
async fn ac7_a_static_bearer_server_never_touches_oauth_endpoints() {
    let oauth = FakeOAuthServer::start().await;
    oauth.set_access_token(STATIC_TOKEN);
    let (_temp, host) = host_with(
        vec![with_static_token(http_server("remote", &oauth.mcp_url()))],
        static_token_secrets("remote"),
    );
    host.clone().start().await;
    let row = wait_state(&host, "remote", McpServerState::Ready).await;
    assert_eq!(row.tool_count, 3);

    let error = host
        .login_start("remote", true)
        .await
        .expect_err("a static bearer server refuses OAuth login");
    assert_eq!(format!("{error:?}"), "NotOAuth");

    for request in oauth.requests() {
        let path = request.path.split('?').next().unwrap_or_default();
        assert_eq!(path, "/mcp", "only the MCP endpoint was touched: {path}");
    }
    host.shutdown().await;
}

/// AC-8: the first 401 only marks `auth_required`; nothing opens a browser.
#[tokio::test]
async fn ac8_the_first_401_does_not_open_a_browser() {
    let oauth = FakeOAuthServer::start().await;
    let (temp, host) = host_with(
        vec![http_server("remote", &oauth.mcp_url())],
        Arc::new(InMemorySecretStore::new()),
    );
    host.clone().start().await;

    let row = wait_state(&host, "remote", McpServerState::AuthRequired).await;
    assert_eq!(row.tool_count, 0);
    assert!(
        row.error
            .as_deref()
            .is_some_and(|error| error.contains("rsia mcp login remote")),
        "the status names the login command: {:?}",
        row.error
    );
    assert!(host.ready_specs().is_empty(), "no tools are listed");

    for request in oauth.requests() {
        assert_eq!(
            request.path, "/mcp",
            "the 401 opened no authorization, token, or registration endpoint"
        );
    }
    assert_eq!(oauth.token_requests(), 0);
    assert_eq!(oauth.registration_requests(), 0);
    wait_for_path_log(
        &daemon_log_path(&temp),
        "mcp.auth_required server=remote transport=http reason=handshake",
    );
    host.shutdown().await;
}

/// AC-10: a pre-registered client id skips dynamic registration.
#[tokio::test]
async fn ac10_a_pre_registered_client_id_skips_registration() {
    let oauth = FakeOAuthServer::start().await;
    let mut server = http_server("remote", &oauth.mcp_url());
    server.client_id = Some("preset".to_owned());
    let (_temp, host) = host_with(vec![server], Arc::new(InMemorySecretStore::new()));
    host.clone().start().await;
    wait_state(&host, "remote", McpServerState::AuthRequired).await;

    let start = host
        .login_start("remote", true)
        .await
        .expect("a manual login starts");
    let params = query_of(&start.authorization_url);
    assert_eq!(params.get("client_id").map(String::as_str), Some("preset"));
    assert_eq!(
        oauth.registration_requests(),
        0,
        "a configured client id skips DCR"
    );

    let callback = oauth.open_authorize(&start.authorization_url).await;
    let outcome = host
        .login_complete("remote", &start.login_id, &callback)
        .await
        .expect("the preset client completes the login");
    assert_eq!(outcome.state, McpServerState::Ready);
    assert_eq!(outcome.tool_count, 3);
    assert_eq!(oauth.registration_requests(), 0);
    host.shutdown().await;
}
