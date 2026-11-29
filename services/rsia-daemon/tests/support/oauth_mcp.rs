//! A fake OAuth authorization server plus a protected `/mcp` endpoint.
//!
//! The fixture reuses [`FakeHttpServer`] for the wire layer and adds the
//! routes an MCP OAuth client needs: protected-resource metadata,
//! authorization-server metadata, dynamic client registration, an
//! authorization endpoint that records the PKCE challenge, the token
//! endpoint with PKCE and refresh checks, and `/mcp` behind bearer
//! enforcement. Every request is recorded so a test can assert the wire shape,
//! and the token set rotates on every successful exchange or refresh.

#[path = "http_mcp.rs"]
mod http_mcp;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use http_mcp::{FakeHttpServer, Reply};
pub use http_mcp::{Request, body_method};

/// How long a token response is held so concurrent 401s queue on the
/// client's single-flight refresh lock.
const TOKEN_ANSWER_DELAY: Duration = Duration::from_millis(150);

/// What one authorization request registered.
#[derive(Clone)]
struct Grant {
    challenge: String,
    redirect_uri: String,
    client_id: String,
}

/// The fixture's shared mutable state.
struct State {
    access: Option<String>,
    refresh: Option<String>,
    refresh_fails: bool,
    token_requests: usize,
    registration_requests: usize,
    last_access: Option<String>,
    next: u64,
    grants: BTreeMap<String, Grant>,
}

impl State {
    fn new() -> Self {
        Self {
            access: None,
            refresh: None,
            refresh_fails: false,
            token_requests: 0,
            registration_requests: 0,
            last_access: None,
            next: 0,
            grants: BTreeMap::new(),
        }
    }

    /// Rotate the whole token set and answer the token response body.
    fn issue(&mut self) -> Value {
        self.next += 1;
        let access = format!("access-{}", self.next);
        let refresh = format!("refresh-{}", self.next);
        self.last_access = Some(access.clone());
        self.access = Some(access.clone());
        self.refresh = Some(refresh.clone());
        json!({
            "access_token": access,
            "refresh_token": refresh,
            "expires_in": 3600,
            "scope": "read write",
        })
    }
}

/// A running fake OAuth server.
pub struct FakeOAuthServer {
    inner: FakeHttpServer,
    state: Arc<Mutex<State>>,
}

impl FakeOAuthServer {
    /// Binds a loopback port and serves every OAuth and MCP route.
    pub async fn start() -> Self {
        let state = Arc::new(Mutex::new(State::new()));
        let shared = Arc::clone(&state);
        let inner = FakeHttpServer::start(move |request| handle(request, &shared)).await;
        Self { inner, state }
    }

    /// The protected MCP endpoint the daemon is configured with.
    pub fn mcp_url(&self) -> String {
        self.inner.url()
    }

    /// Make `token` the access token `/mcp` accepts.
    pub fn set_access_token(&self, token: &str) {
        let mut state = lock(&self.state);
        state.access = Some(token.to_owned());
        state.last_access = Some(token.to_owned());
    }

    /// Answer `invalid_grant` to every refresh-token request.
    pub fn set_refresh_fails(&self, fails: bool) {
        lock(&self.state).refresh_fails = fails;
    }

    /// How many `POST /token` requests arrived.
    pub fn token_requests(&self) -> usize {
        lock(&self.state).token_requests
    }

    /// How many `POST /register` requests arrived.
    pub fn registration_requests(&self) -> usize {
        lock(&self.state).registration_requests
    }

    /// Every request the fixture received, in arrival order.
    pub fn requests(&self) -> Vec<Request> {
        self.inner.requests()
    }

    /// The access token `/mcp` currently accepts.
    pub fn last_access_token(&self) -> Option<String> {
        lock(&self.state).last_access.clone()
    }

    /// Simulate the browser opening an authorization URL.
    ///
    /// The fixture records the PKCE challenge and redirects. The returned
    /// value is the loopback callback URL a browser would follow.
    pub async fn open_authorize(&self, authorization_url: &str) -> String {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .expect("an authorization client");
        let response = client
            .get(authorization_url)
            .send()
            .await
            .expect("the authorization endpoint answers");
        assert_eq!(
            response.status().as_u16(),
            302,
            "the authorization endpoint must redirect"
        );
        response
            .headers()
            .get("location")
            .and_then(|value| value.to_str().ok())
            .expect("an authorization redirect")
            .to_owned()
    }
}

/// Dispatch one fixture request.
fn handle(request: &Request, state: &Mutex<State>) -> Reply {
    let (path, query) = split_path(&request.path);
    match (request.method.as_str(), path) {
        ("GET", "/.well-known/oauth-protected-resource/mcp") => {
            let origin = origin(request);
            Reply::json(json!({
                "resource": format!("{origin}/mcp"),
                "authorization_servers": [origin],
                "scopes_supported": ["read", "write"],
            }))
        }
        ("GET", "/.well-known/oauth-authorization-server") => {
            let origin = origin(request);
            Reply::json(json!({
                "issuer": origin,
                "authorization_endpoint": format!("{origin}/authorize"),
                "token_endpoint": format!("{origin}/token"),
                "registration_endpoint": format!("{origin}/register"),
            }))
        }
        ("POST", "/register") => register(request, state),
        ("GET", "/authorize") => authorize(query, state),
        ("POST", "/token") => token(request, state),
        ("POST" | "DELETE" | "GET", "/mcp") => mcp(request, state),
        _ => Reply::status(404),
    }
}

/// Dynamic client registration.
fn register(request: &Request, state: &Mutex<State>) -> Reply {
    let body: Value = serde_json::from_slice(&request.raw_body).unwrap_or(Value::Null);
    let redirect_uris = body
        .get("redirect_uris")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert!(
        !redirect_uris.is_empty(),
        "registration must name a redirect URI"
    );
    let mut state = lock(state);
    state.registration_requests += 1;
    let client_id = format!("client-{}", state.registration_requests);
    Reply::Json {
        status: 201,
        headers: Vec::new(),
        body: json!({"client_id": client_id}),
    }
}

/// The authorization endpoint: record the PKCE challenge and redirect.
fn authorize(query: &str, state: &Mutex<State>) -> Reply {
    let params = form(query.as_bytes());
    let code = {
        let mut state = lock(state);
        state.next += 1;
        let code = format!("code-{}", state.next);
        state.grants.insert(
            code.clone(),
            Grant {
                challenge: params.get("code_challenge").cloned().unwrap_or_default(),
                redirect_uri: params.get("redirect_uri").cloned().unwrap_or_default(),
                client_id: params.get("client_id").cloned().unwrap_or_default(),
            },
        );
        code
    };
    let redirect_uri = params.get("redirect_uri").cloned().unwrap_or_default();
    let state_value = params.get("state").cloned().unwrap_or_default();
    Reply::Status {
        status: 302,
        headers: vec![(
            "Location",
            format!("{redirect_uri}?code={code}&state={state_value}"),
        )],
        body: Vec::new(),
    }
}

/// The token endpoint: PKCE for codes, rotation for both grants.
fn token(request: &Request, state: &Mutex<State>) -> Reply {
    let form = request.form();
    let grant_type = form.get("grant_type").map(String::as_str).unwrap_or("");
    let mut state = lock(state);
    state.token_requests += 1;

    if grant_type == "refresh_token" && state.refresh_fails {
        return json_status(400, json!({"error": "invalid_grant"}));
    }

    match grant_type {
        "authorization_code" => {
            let code = form.get("code").cloned().unwrap_or_default();
            let Some(grant) = state.grants.remove(&code) else {
                return json_status(400, json!({"error": "invalid_grant"}));
            };
            let verifier = form.get("code_verifier").cloned().unwrap_or_default();
            if s256(&verifier) != grant.challenge {
                return json_status(400, json!({"error": "invalid_grant"}));
            }
            if form.get("redirect_uri") != Some(&grant.redirect_uri) {
                return json_status(400, json!({"error": "invalid_grant"}));
            }
            if form.get("client_id") != Some(&grant.client_id) {
                return json_status(400, json!({"error": "invalid_grant"}));
            }
            let body = state.issue();
            Reply::delay(TOKEN_ANSWER_DELAY, Reply::json(body))
        }
        "refresh_token" => {
            let presented = form.get("refresh_token").cloned().unwrap_or_default();
            if state.refresh.as_deref() != Some(presented.as_str()) {
                return json_status(400, json!({"error": "invalid_grant"}));
            }
            let body = state.issue();
            Reply::delay(TOKEN_ANSWER_DELAY, Reply::json(body))
        }
        _ => json_status(400, json!({"error": "unsupported_grant_type"})),
    }
}

/// The protected MCP endpoint, behind bearer enforcement.
fn mcp(request: &Request, state: &Mutex<State>) -> Reply {
    let authorized = {
        let state = lock(state);
        state.access.as_ref().is_some_and(|access| {
            request.headers.get("authorization") == Some(&format!("Bearer {access}"))
        })
    };
    if !authorized {
        return Reply::Status {
            status: 401,
            headers: vec![(
                "WWW-Authenticate",
                "Bearer error=\"invalid_token\"".to_owned(),
            )],
            body: Vec::new(),
        };
    }
    if request.method == "DELETE" {
        return Reply::status(204);
    }
    match body_method(&request.body) {
        Some("initialize") => Reply::json_with(
            json!({
                "jsonrpc": "2.0",
                "id": request.body.get("id").cloned().unwrap_or(json!(0)),
                "result": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "fake-oauth", "version": "1.2.3"},
                },
            }),
            vec![("Mcp-Session-Id", "oauth-session".to_owned())],
        ),
        Some("notifications/initialized") => Reply::status(202),
        Some("tools/list") => Reply::json(json!({
            "jsonrpc": "2.0",
            "id": request.body.get("id").cloned().unwrap_or(json!(0)),
            "result": {"tools": [
                tool("echo"),
                tool("alpha"),
                tool("beta"),
            ]},
        })),
        Some("tools/call") => Reply::json(json!({
            "jsonrpc": "2.0",
            "id": request.body.get("id").cloned().unwrap_or(json!(0)),
            "result": {
                "content": [{"type": "text", "text": "ok"}],
                "isError": false,
            },
        })),
        _ => Reply::status(202),
    }
}

/// One `tools/list` entry.
fn tool(name: &str) -> Value {
    json!({
        "name": name,
        "description": format!("the {name} tool"),
        "inputSchema": {"type": "object"},
    })
}

/// A JSON reply with a non-200 status.
fn json_status(status: u16, body: Value) -> Reply {
    Reply::Json {
        status,
        headers: Vec::new(),
        body,
    }
}

/// `scheme://host[:port]` from the request's `Host` header.
fn origin(request: &Request) -> String {
    let host = request
        .headers
        .get("host")
        .cloned()
        .unwrap_or_else(|| "127.0.0.1".to_owned());
    format!("http://{host}")
}

/// Split a request target into its path and query.
fn split_path(target: &str) -> (&str, &str) {
    target.split_once('?').unwrap_or((target, ""))
}

/// Percent-decode a query string.
fn form(raw: &[u8]) -> BTreeMap<String, String> {
    url::form_urlencoded::parse(raw)
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect()
}

/// `base64url(SHA-256(value))`, the PKCE S256 challenge.
fn s256(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(value.as_bytes()))
}

/// Lock the fixture state, recovering a poisoned lock.
fn lock(state: &Mutex<State>) -> std::sync::MutexGuard<'_, State> {
    state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
