//! RFC 9728 protected-resource metadata, RFC 8414 authorization-server
//! metadata, dynamic client registration, and the token endpoint.
//!
//! Every response body is bounded and every failure is reported as an
//! [`OAuthError`]; response bodies and `error_description` values never reach
//! an error value or a log line.

// Consumed by the OAuth login and refresh paths added by later tasks of this
// feature; until then nothing in the daemon calls it.
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::header::{ACCEPT, ACCEPT_ENCODING, CONTENT_TYPE};
use rsia_core::config::{MAX_MCP_OAUTH_METADATA_BYTES, MCP_OAUTH_METADATA_TIMEOUT_MS};
use rsia_extension::SecretValue;
use serde_json::{Value, json};
use tokio::time::timeout;

use super::OAuthError;
use super::store::TokenRecord;

/// The longest any discovery, registration, or token request may take.
const TIMEOUT: Duration = Duration::from_millis(MCP_OAUTH_METADATA_TIMEOUT_MS);
/// The largest accepted access or refresh token, in bytes.
const MAX_TOKEN_BYTES: usize = 8192;
/// The registered client name.
const CLIENT_NAME: &str = "rsia";

/// The endpoints a completed discovery produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Endpoints {
    /// Where the user authorizes the client.
    pub authorization_endpoint: String,
    /// Where codes are exchanged and tokens refreshed.
    pub token_endpoint: String,
    /// Where a public client registers, when the server supports DCR.
    pub registration_endpoint: Option<String>,
    /// The protected resource the tokens are scoped to.
    pub resource: String,
    /// The scopes the resource advertises.
    pub scopes: Vec<String>,
}

/// The parts of an [`Endpoints`] a token request reads.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TokenTarget<'a> {
    /// Where codes are exchanged and tokens refreshed.
    pub token_endpoint: &'a str,
    /// The protected resource the tokens are scoped to.
    pub resource: &'a str,
    /// The scopes the resource advertises.
    pub scopes: &'a [String],
}

/// Discover the authorization server and protected-resource metadata for
/// `mcp_url`.
///
/// # Errors
///
/// Returns [`OAuthError::Discovery`] when either metadata document is absent or
/// unusable, [`OAuthError::Transport`] when a request cannot complete, and
/// [`OAuthError::TooLarge`] when a document exceeds the byte cap.
pub(crate) async fn discover(
    client: &reqwest::Client,
    mcp_url: &reqwest::Url,
) -> Result<Endpoints, OAuthError> {
    let origin = origin_of(mcp_url);
    let path = mcp_url.path();
    let mut candidates = Vec::with_capacity(2);
    if path != "/" && !path.is_empty() {
        candidates.push(format!(
            "{origin}/.well-known/oauth-protected-resource{path}"
        ));
    }
    candidates.push(format!("{origin}/.well-known/oauth-protected-resource"));

    let mut protected = None;
    for candidate in candidates {
        let Some(value) = get_metadata(client, &candidate)
            .await
            .map_err(metadata_error)?
        else {
            continue;
        };
        if issuer_of(&value).is_some() {
            protected = Some(value);
            break;
        }
    }
    let protected = protected.ok_or(OAuthError::Discovery)?;

    let issuer = issuer_of(&protected).ok_or(OAuthError::Discovery)?;
    let issuer_url = reqwest::Url::parse(&issuer).map_err(|_| OAuthError::Discovery)?;
    validate_endpoint(&issuer_url)?;

    let mut metadata = None;
    for candidate in authorization_server_candidates(&issuer_url) {
        if let Some(value) = get_metadata(client, &candidate)
            .await
            .map_err(metadata_error)?
        {
            metadata = Some(value);
            break;
        }
    }
    let metadata = metadata.ok_or(OAuthError::Discovery)?;

    let authorization_endpoint = endpoint_field(&metadata, "authorization_endpoint")?;
    let token_endpoint = endpoint_field(&metadata, "token_endpoint")?;
    let registration_endpoint = match metadata.get("registration_endpoint") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => {
            let url = reqwest::Url::parse(value).map_err(|_| OAuthError::Discovery)?;
            validate_endpoint(&url)?;
            Some(value.clone())
        }
        Some(_) => return Err(OAuthError::Discovery),
    };

    let resource = protected
        .get("resource")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| resource_of(mcp_url));

    let scopes = protected
        .get("scopes_supported")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    Ok(Endpoints {
        authorization_endpoint,
        token_endpoint,
        registration_endpoint,
        resource,
        scopes,
    })
}

/// Register this client with `redirect_uri` and answer its `client_id`.
///
/// # Errors
///
/// Returns [`OAuthError::Registration`] when the server offers no registration
/// endpoint or answers without a usable `client_id`, plus the transport,
/// protocol, and size failures of the metadata request.
pub(crate) async fn register(
    client: &reqwest::Client,
    endpoints: &Endpoints,
    redirect_uri: &str,
) -> Result<String, OAuthError> {
    let registration_endpoint = endpoints
        .registration_endpoint
        .as_deref()
        .ok_or(OAuthError::Registration)?;
    let body = json!({
        "client_name": CLIENT_NAME,
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    });
    let value = post_json(client, registration_endpoint, &body).await?;
    match value.get("client_id").and_then(Value::as_str) {
        Some(client_id) if !client_id.is_empty() => Ok(client_id.to_owned()),
        _ => Err(OAuthError::Registration),
    }
}

/// Exchange an authorization code for a token set.
///
/// # Errors
///
/// Returns [`OAuthError::Rejected`] when the token endpoint refuses the code,
/// [`OAuthError::Protocol`] when the token document is malformed, and the
/// transport and size failures of the token request.
pub(crate) async fn exchange_code(
    client: &reqwest::Client,
    target: TokenTarget<'_>,
    client_id: &str,
    redirect_uri: &str,
    code: &str,
    verifier: &str,
) -> Result<TokenRecord, OAuthError> {
    let value = post_form(
        client,
        target.token_endpoint,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("client_id", client_id),
            ("code_verifier", verifier),
            ("resource", target.resource),
        ],
    )
    .await?;

    let access = required_token(&value, "access_token")?;
    let refresh = optional_token(&value, "refresh_token")?;
    let scopes = match value.get("scope").and_then(Value::as_str) {
        Some(scope) => split_scopes(scope),
        None => target.scopes.to_vec(),
    };

    Ok(TokenRecord {
        access: SecretValue::new(access),
        refresh: refresh.map(SecretValue::new),
        expires_at: expires_at(&value)?,
        token_endpoint: target.token_endpoint.to_owned(),
        client_id: client_id.to_owned(),
        resource: target.resource.to_owned(),
        scopes,
    })
}

/// Refresh the token set in `record`.
///
/// # Errors
///
/// Returns [`OAuthError::Protocol`] when `record` carries no refresh token or
/// the answer is malformed, [`OAuthError::Rejected`] when the server refuses
/// the grant, and the transport and size failures of the token request.
pub(crate) async fn refresh(
    client: &reqwest::Client,
    record: &TokenRecord,
) -> Result<TokenRecord, OAuthError> {
    let refresh_token = record.refresh.as_ref().ok_or(OAuthError::Protocol)?;
    let value = post_form(
        client,
        &record.token_endpoint,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.expose()),
            ("client_id", &record.client_id),
            ("resource", &record.resource),
        ],
    )
    .await?;

    let access = required_token(&value, "access_token")?;
    let new_refresh = optional_token(&value, "refresh_token")?;
    let scopes = match value.get("scope").and_then(Value::as_str) {
        Some(scope) => split_scopes(scope),
        None => record.scopes.clone(),
    };

    Ok(TokenRecord {
        access: SecretValue::new(access),
        refresh: Some(SecretValue::new(
            new_refresh.unwrap_or_else(|| refresh_token.expose().to_owned()),
        )),
        expires_at: expires_at(&value)?,
        token_endpoint: record.token_endpoint.clone(),
        client_id: record.client_id.clone(),
        resource: record.resource.clone(),
        scopes,
    })
}

/// `scheme://host[:port]` of `url`.
fn origin_of(url: &reqwest::Url) -> String {
    url.origin().ascii_serialization()
}

/// The MCP URL without its query or fragment.
fn resource_of(url: &reqwest::Url) -> String {
    let mut resource = url.clone();
    resource.set_query(None);
    resource.set_fragment(None);
    resource.into()
}

/// The non-empty first authorization server in `value`.
fn issuer_of(value: &Value) -> Option<String> {
    value
        .get("authorization_servers")
        .and_then(Value::as_array)
        .and_then(|servers| servers.first())
        .and_then(Value::as_str)
        .filter(|issuer| !issuer.is_empty())
        .map(str::to_owned)
}

/// The authorization-server metadata URLs to try for `issuer`, in order.
fn authorization_server_candidates(issuer: &reqwest::Url) -> Vec<String> {
    let trimmed = issuer.as_str().trim_end_matches('/');
    let mut candidates = vec![format!("{trimmed}/.well-known/oauth-authorization-server")];
    let path = issuer.path();
    if path != "/" && !path.is_empty() {
        candidates.push(format!(
            "{}/.well-known/oauth-authorization-server{}",
            origin_of(issuer),
            path.trim_end_matches('/')
        ));
    }
    candidates
}

/// A required endpoint string, validated as `https` or loopback `http`.
///
/// # Errors
///
/// Returns [`OAuthError::Discovery`] when the field is missing, not a string,
/// or not an acceptable endpoint URL.
fn endpoint_field(value: &Value, field: &str) -> Result<String, OAuthError> {
    let raw = value
        .get(field)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or(OAuthError::Discovery)?;
    let url = reqwest::Url::parse(raw).map_err(|_| OAuthError::Discovery)?;
    validate_endpoint(&url)?;
    Ok(raw.to_owned())
}

/// Reject endpoints that are not `https` (or loopback `http`), or that carry
/// userinfo or a fragment.
///
/// # Errors
///
/// Returns [`OAuthError::Discovery`] for any endpoint that fails those rules.
fn validate_endpoint(url: &reqwest::Url) -> Result<(), OAuthError> {
    if !url.has_host() || url.fragment().is_some() || !url.username().is_empty() {
        return Err(OAuthError::Discovery);
    }
    if url.password().is_some() {
        return Err(OAuthError::Discovery);
    }
    match url.scheme() {
        "https" => Ok(()),
        "http" if is_loopback(url) => Ok(()),
        _ => Err(OAuthError::Discovery),
    }
}

/// Whether `url`'s host is a loopback name or address.
fn is_loopback(url: &reqwest::Url) -> bool {
    matches!(
        url.host_str(),
        Some("127.0.0.1" | "::1" | "[::1]" | "localhost")
    )
}

/// A malformed metadata document is a discovery failure, not a protocol one.
fn metadata_error(error: OAuthError) -> OAuthError {
    match error {
        OAuthError::Protocol | OAuthError::Discovery => OAuthError::Discovery,
        other => other,
    }
}

/// GET one metadata document. A non-2xx answer is `None` so the caller can try
/// the next candidate URL.
///
/// # Errors
///
/// Returns [`OAuthError::Transport`] when the request or timeout fails,
/// [`OAuthError::TooLarge`] when the body exceeds the cap, and
/// [`OAuthError::Protocol`] when the body is not JSON.
async fn get_metadata(client: &reqwest::Client, url: &str) -> Result<Option<Value>, OAuthError> {
    timeout(TIMEOUT, async {
        let response = send(client.get(url)).await?;
        if !response.status().is_success() {
            return Ok(None);
        }
        read_json(response).await.map(Some)
    })
    .await
    .map_err(|_| OAuthError::Transport)?
}

/// POST a JSON document and read a successful JSON answer.
///
/// # Errors
///
/// Returns [`OAuthError::Protocol`] when the body cannot be serialized or
/// parsed, plus the transport, timeout, size, and rejection failures of the
/// request.
async fn post_json(client: &reqwest::Client, url: &str, body: &Value) -> Result<Value, OAuthError> {
    let payload = serde_json::to_vec(body).map_err(|_| OAuthError::Protocol)?;
    let request = client
        .post(url)
        .header(CONTENT_TYPE, "application/json")
        .body(payload);
    timeout(TIMEOUT, async { finish(send(request).await?).await })
        .await
        .map_err(|_| OAuthError::Transport)?
}

/// POST a form and read a successful JSON answer.
///
/// # Errors
///
/// Returns the transport, timeout, size, rejection, and protocol failures of
/// the request.
async fn post_form(
    client: &reqwest::Client,
    url: &str,
    fields: &[(&str, &str)],
) -> Result<Value, OAuthError> {
    // The serializer borrows a non-`Send` closure, so it must be finished
    // and dropped before the request future is awaited: `refresh` is used by
    // the single-flight source, whose future must be `Send`.
    let payload = {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.extend_pairs(fields);
        form.finish()
    };
    let request = client
        .post(url)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(payload);
    timeout(TIMEOUT, async { finish(send(request).await?).await })
        .await
        .map_err(|_| OAuthError::Transport)?
}

/// Send a request with the shared headers.
///
/// # Errors
///
/// Returns [`OAuthError::Transport`] when the request cannot be sent.
async fn send(request: reqwest::RequestBuilder) -> Result<reqwest::Response, OAuthError> {
    let request = request
        .header(ACCEPT, "application/json")
        .header(ACCEPT_ENCODING, "identity");
    request.send().await.map_err(|_| OAuthError::Transport)
}

/// Map a completed response to JSON, rejecting error statuses and `error`
/// documents without ever reading or reporting their bodies.
///
/// # Errors
///
/// Returns [`OAuthError::Rejected`] for a non-2xx status or a non-null
/// `error`, plus the transport, size, and protocol failures of the body.
async fn finish(response: reqwest::Response) -> Result<Value, OAuthError> {
    if !response.status().is_success() {
        return Err(OAuthError::Rejected);
    }
    let value = read_json(response).await?;
    match value.get("error") {
        // An explicit `error: null` is absent, not a rejection.
        None | Some(Value::Null) => Ok(value),
        Some(_) => Err(OAuthError::Rejected),
    }
}

/// Read a body with a hard byte cap, then parse it.
///
/// # Errors
///
/// Returns [`OAuthError::TooLarge`] when the body exceeds the cap,
/// [`OAuthError::Transport`] when a chunk cannot be read, and
/// [`OAuthError::Protocol`] when the body is not JSON.
async fn read_json(mut response: reqwest::Response) -> Result<Value, OAuthError> {
    let mut body = Vec::new();
    loop {
        let chunk = response.chunk().await.map_err(|_| OAuthError::Transport)?;
        let Some(chunk) = chunk else {
            break;
        };
        if body.len() + chunk.len() > MAX_MCP_OAUTH_METADATA_BYTES {
            return Err(OAuthError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| OAuthError::Protocol)
}

/// A required, well-shaped token string.
///
/// # Errors
///
/// Returns [`OAuthError::Protocol`] when the field is missing or malformed.
fn required_token(value: &Value, field: &str) -> Result<String, OAuthError> {
    optional_token(value, field)?.ok_or(OAuthError::Protocol)
}

/// An optional, well-shaped token string.
///
/// # Errors
///
/// Returns [`OAuthError::Protocol`] when the field is present but malformed.
fn optional_token(value: &Value, field: &str) -> Result<Option<String>, OAuthError> {
    match value.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(token)) if token_is_well_formed(token) => Ok(Some(token.clone())),
        Some(_) => Err(OAuthError::Protocol),
    }
}

/// Whether `token` is non-empty, printable ASCII, and bounded.
fn token_is_well_formed(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_TOKEN_BYTES
        && token.bytes().all(|byte| byte.is_ascii_graphic())
}

/// `expires_at` from `expires_in`, in seconds.
///
/// # Errors
///
/// Returns [`OAuthError::Protocol`] when the field is present but not a
/// non-negative integer, or when the clock or the sum overflows.
fn expires_at(value: &Value) -> Result<Option<i64>, OAuthError> {
    match value.get("expires_in") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => {
            let seconds = number.as_i64().ok_or(OAuthError::Protocol)?;
            if seconds < 0 {
                return Err(OAuthError::Protocol);
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| OAuthError::Protocol)?
                .as_secs();
            let now = i64::try_from(now).map_err(|_| OAuthError::Protocol)?;
            seconds
                .checked_add(now)
                .map(Some)
                .ok_or(OAuthError::Protocol)
        }
        Some(_) => Err(OAuthError::Protocol),
    }
}

/// Split a space-separated `scope` value.
fn split_scopes(scope: &str) -> Vec<String> {
    scope.split_whitespace().map(str::to_owned).collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    /// One request the stub received.
    #[derive(Clone, Debug)]
    struct Captured {
        method: String,
        path: String,
        headers: BTreeMap<String, String>,
        body: Vec<u8>,
    }

    /// A local HTTP server answering from a scripted route table.
    struct Stub {
        base: String,
        requests: Arc<Mutex<Vec<Captured>>>,
    }

    impl Stub {
        async fn start(routes: Vec<(&'static str, u16, Vec<u8>)>) -> Self {
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("a loopback listener");
            let port = listener.local_addr().expect("a bound address").port();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let recorded = Arc::clone(&requests);
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let recorded = Arc::clone(&recorded);
                    let routes = routes.clone();
                    tokio::spawn(async move {
                        let Some(captured) = read_request(&mut stream).await else {
                            return;
                        };
                        let path = captured.path.clone();
                        recorded
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(captured);
                        let (status, body) = routes
                            .iter()
                            .find(|(route, _, _)| *route == path)
                            .map(|(_, status, body)| (*status, body.clone()))
                            .unwrap_or((404, Vec::new()));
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

        fn requests(&self) -> Vec<Captured> {
            self.requests
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }
    }

    async fn read_request(stream: &mut tokio::net::TcpStream) -> Option<Captured> {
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
        body.truncate(length);

        let mut lines = head.split("\r\n");
        let mut request_line = lines.next()?.split_whitespace();
        let method = request_line.next()?.to_owned();
        let path = request_line.next().unwrap_or_default().to_owned();
        let mut headers = BTreeMap::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            if let Some((name, value)) = line.split_once(':') {
                headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
            }
        }
        Some(Captured {
            method,
            path,
            headers,
            body,
        })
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

    fn json_body(value: Value) -> Vec<u8> {
        serde_json::to_vec(&value).unwrap()
    }

    fn test_client() -> reqwest::Client {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .unwrap()
    }

    fn decode_form(body: &[u8]) -> BTreeMap<String, String> {
        url::form_urlencoded::parse(body)
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect()
    }

    #[tokio::test]
    async fn discovery_reads_the_resource_and_authorization_server_metadata() {
        let prm_path = "/.well-known/oauth-protected-resource/mcp";
        let as_path = "/tenant/.well-known/oauth-authorization-server";
        // The issuer is only known once the stub is bound, so the AS route is
        // served for every path below the well-known prefix.
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let base = format!("http://127.0.0.1:{port}");
        let issuer = format!("{base}/tenant");
        let prm = json_body(json!({
            "resource": "https://mcp.example.com",
            "authorization_servers": [issuer],
            "scopes_supported": ["read", "write"],
        }));
        let metadata = json_body(json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{base}/authorize"),
            "token_endpoint": format!("{base}/token"),
            "registration_endpoint": format!("{base}/register"),
        }));
        let routes = vec![(prm_path, 200, prm), (as_path, 200, metadata)];
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let recorded = Arc::clone(&recorded);
                let routes = routes.clone();
                tokio::spawn(async move {
                    let Some(captured) = read_request(&mut stream).await else {
                        return;
                    };
                    let path = captured.path.clone();
                    recorded.lock().unwrap().push(captured);
                    let (status, body) = routes
                        .iter()
                        .find(|(route, _, _)| *route == path)
                        .map(|(_, status, body)| (*status, body.clone()))
                        .unwrap_or((404, Vec::new()));
                    write_response(&mut stream, status, &body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let client = test_client();
        let mcp_url = reqwest::Url::parse(&format!("{base}/mcp?x=1")).unwrap();
        let endpoints = discover(&client, &mcp_url).await.expect("discovery");

        assert_eq!(
            endpoints.authorization_endpoint,
            format!("{base}/authorize")
        );
        assert_eq!(endpoints.token_endpoint, format!("{base}/token"));
        assert_eq!(
            endpoints.registration_endpoint.as_deref(),
            Some(format!("{base}/register").as_str())
        );
        assert_eq!(endpoints.resource, "https://mcp.example.com");
        assert_eq!(
            endpoints.scopes,
            vec!["read".to_owned(), "write".to_owned()]
        );

        let requests = requests.lock().unwrap().clone();
        let paths: Vec<&str> = requests
            .iter()
            .map(|request| request.path.as_str())
            .collect();
        assert_eq!(paths, vec![prm_path, as_path]);
        assert!(requests.iter().all(|request| request.method == "GET"));
        assert!(
            requests
                .iter()
                .all(|request| request.headers["accept"] == "application/json")
        );
        assert!(
            requests
                .iter()
                .all(|request| request.headers["accept-encoding"] == "identity")
        );
    }

    #[tokio::test]
    async fn empty_authorization_servers_is_a_discovery_failure() {
        let body = json_body(json!({ "authorization_servers": [] }));
        let stub = Stub::start(vec![
            (
                "/.well-known/oauth-protected-resource/mcp",
                200,
                body.clone(),
            ),
            ("/.well-known/oauth-protected-resource", 200, body),
        ])
        .await;
        let client = test_client();
        let mcp_url = reqwest::Url::parse(&format!("{}/mcp", stub.base)).unwrap();

        assert!(matches!(
            discover(&client, &mcp_url).await,
            Err(OAuthError::Discovery)
        ));
    }

    #[tokio::test]
    async fn registration_returns_the_client_id() {
        let stub = Stub::start(vec![(
            "/register",
            201,
            json_body(json!({ "client_id": "client-42" })),
        )])
        .await;
        let endpoints = Endpoints {
            authorization_endpoint: format!("{}/authorize", stub.base),
            token_endpoint: format!("{}/token", stub.base),
            registration_endpoint: Some(format!("{}/register", stub.base)),
            resource: "https://mcp.example.com".to_owned(),
            scopes: Vec::new(),
        };
        let client = test_client();

        let client_id = register(&client, &endpoints, "http://127.0.0.1:7777/callback")
            .await
            .expect("registration");
        assert_eq!(client_id, "client-42");

        let requests = stub.requests();
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert_eq!(request.method, "POST");
        assert_eq!(request.headers["content-type"], "application/json");
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(body["client_name"], "rsia");
        assert_eq!(
            body["redirect_uris"],
            json!(["http://127.0.0.1:7777/callback"])
        );
        assert_eq!(
            body["grant_types"],
            json!(["authorization_code", "refresh_token"])
        );
        assert_eq!(body["response_types"], json!(["code"]));
        assert_eq!(body["token_endpoint_auth_method"], "none");
        assert_eq!(body.as_object().unwrap().len(), 5);
    }

    #[tokio::test]
    async fn token_exchange_sends_the_verifier_and_resource() {
        let stub = Stub::start(vec![(
            "/token",
            200,
            json_body(json!({
                "access_token": "access-1",
                "refresh_token": "refresh-1",
                "expires_in": 3600,
                "scope": "read write",
            })),
        )])
        .await;
        let token_endpoint = format!("{}/token", stub.base);
        let scopes = vec!["read".to_owned()];
        let target = TokenTarget {
            token_endpoint: &token_endpoint,
            resource: "https://mcp.example.com",
            scopes: &scopes,
        };
        let client = test_client();

        let record = exchange_code(
            &client,
            target,
            "client-1",
            "http://127.0.0.1:7777/callback",
            "code-1",
            "verifier-1",
        )
        .await
        .expect("token exchange");

        assert_eq!(record.access.expose(), "access-1");
        assert_eq!(
            record.refresh.as_ref().map(SecretValue::expose),
            Some("refresh-1")
        );
        assert_eq!(record.token_endpoint, token_endpoint);
        assert_eq!(record.client_id, "client-1");
        assert_eq!(record.resource, "https://mcp.example.com");
        assert_eq!(record.scopes, vec!["read".to_owned(), "write".to_owned()]);
        assert!(record.expires_at.is_some());

        let requests = stub.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].headers["content-type"],
            "application/x-www-form-urlencoded"
        );
        let form = decode_form(&requests[0].body);
        assert_eq!(form["grant_type"], "authorization_code");
        assert_eq!(form["code"], "code-1");
        assert_eq!(form["redirect_uri"], "http://127.0.0.1:7777/callback");
        assert_eq!(form["client_id"], "client-1");
        assert_eq!(form["code_verifier"], "verifier-1");
        assert_eq!(form["resource"], "https://mcp.example.com");
        assert_eq!(form.len(), 6);
    }

    #[tokio::test]
    async fn a_token_error_body_is_bounded_and_never_echoed() {
        let marker = "SECRET-ERROR-BODY-MARKER";
        let mut body =
            format!("{{\"error\":\"invalid_grant\",\"error_description\":\"{marker}").into_bytes();
        body.extend(std::iter::repeat_n(b'x', 2 * 1024 * 1024));
        body.extend_from_slice(b"\"}");
        let stub = Stub::start(vec![("/token", 400, body)]).await;
        let token_endpoint = format!("{}/token", stub.base);
        let target = TokenTarget {
            token_endpoint: &token_endpoint,
            resource: "https://mcp.example.com",
            scopes: &[],
        };
        let client = test_client();

        let error = match exchange_code(
            &client,
            target,
            "client-1",
            "http://127.0.0.1:7777/callback",
            "code-1",
            "verifier-1",
        )
        .await
        {
            Ok(_) => panic!("a rejected token request"),
            Err(error) => error,
        };
        assert_eq!(error, OAuthError::Rejected);
        assert_eq!(error.as_str(), "rejected");
        let rendered = format!("{error:?} {}", error.as_str());
        assert!(!rendered.contains(marker));
        assert!(!rendered.contains("invalid_grant"));
    }

    #[tokio::test]
    async fn an_explicit_null_error_is_absent_on_the_token_endpoint() {
        let stub = Stub::start(vec![(
            "/token",
            200,
            json_body(json!({ "access_token": "a", "error": null })),
        )])
        .await;
        let token_endpoint = format!("{}/token", stub.base);
        let target = TokenTarget {
            token_endpoint: &token_endpoint,
            resource: "https://mcp.example.com",
            scopes: &[],
        };
        let client = test_client();

        let record = exchange_code(
            &client,
            target,
            "client-1",
            "http://127.0.0.1:7777/callback",
            "code-1",
            "verifier-1",
        )
        .await
        .expect("an explicit null error is not a rejection");
        assert_eq!(record.access.expose(), "a");
    }

    #[tokio::test]
    async fn refresh_keeps_the_old_refresh_token_when_none_is_returned() {
        let stub = Stub::start(vec![(
            "/token",
            200,
            json_body(json!({ "access_token": "access-2" })),
        )])
        .await;
        let client = test_client();
        let record = TokenRecord {
            access: SecretValue::new("access-1"),
            refresh: Some(SecretValue::new("refresh-1")),
            expires_at: Some(1_000),
            token_endpoint: format!("{}/token", stub.base),
            client_id: "client-1".to_owned(),
            resource: "https://mcp.example.com".to_owned(),
            scopes: vec!["read".to_owned()],
        };

        let refreshed = refresh(&client, &record).await.expect("refresh");
        assert_eq!(refreshed.access.expose(), "access-2");
        assert_eq!(
            refreshed.refresh.as_ref().map(SecretValue::expose),
            Some("refresh-1")
        );
        assert_eq!(refreshed.scopes, vec!["read".to_owned()]);
        assert_eq!(refreshed.token_endpoint, record.token_endpoint);

        let requests = stub.requests();
        assert_eq!(requests.len(), 1);
        let form = decode_form(&requests[0].body);
        assert_eq!(form["grant_type"], "refresh_token");
        assert_eq!(form["refresh_token"], "refresh-1");
        assert_eq!(form["client_id"], "client-1");
        assert_eq!(form["resource"], "https://mcp.example.com");
        assert_eq!(form.len(), 4);
    }

    #[tokio::test]
    async fn a_metadata_document_larger_than_the_cap_is_too_large() {
        let body = vec![b' '; MAX_MCP_OAUTH_METADATA_BYTES + 1];
        let stub = Stub::start(vec![
            (
                "/.well-known/oauth-protected-resource/mcp",
                200,
                body.clone(),
            ),
            ("/.well-known/oauth-protected-resource", 200, body),
        ])
        .await;
        let client = test_client();
        let mcp_url = reqwest::Url::parse(&format!("{}/mcp", stub.base)).unwrap();

        assert!(matches!(
            discover(&client, &mcp_url).await,
            Err(OAuthError::TooLarge)
        ));
    }
}
