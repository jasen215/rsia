//! The loopback redirect listener and the pasted-callback URL parser.
//!
//! A login first tries to bind `127.0.0.1:0` and waits for the browser to hit
//! `/callback`; when no browser can be opened the user pastes the redirect URL
//! instead. Both paths share one query parser, so a pasted URL and a live
//! callback are held to the same `state` and shape checks.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use rsia_core::config::MCP_OAUTH_CALLBACK_MAX_BYTES;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// The loopback address a callback listener binds and accepts.
const LOOPBACK: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);
/// The only path a callback may arrive on.
const CALLBACK_PATH: &str = "/callback";
/// Sent as the body of a successful callback response.
const SUCCESS_BODY: &str = "login complete; you can close this window";
/// Sent as the body of a rejected callback response.
const REJECTED_BODY: &str = "bad request";

/// Why a callback could not produce an authorization code.
///
/// No variant carries a query value or a request byte, so a failure can be
/// logged without leaking callback contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallbackError {
    /// The loopback listener could not be bound.
    Bind,
    /// The callback's `state` did not match the one this login issued.
    StateMismatch,
    /// The authorization server reported an error instead of a code.
    Denied,
    /// The callback request or URL had an unexpected shape.
    Malformed,
    /// No callback arrived within the login timeout.
    Timeout,
    /// Reading or writing the callback connection failed.
    Io,
}

/// A bound loopback listener and the redirect URI that reaches it.
pub struct CallbackListener {
    /// Exactly `http://127.0.0.1:{port}/callback`.
    pub redirect_uri: String,
    /// The socket `wait_for_code` accepts on.
    listener: TcpListener,
}

impl CallbackListener {
    /// The redirect URI to send on the authorization request.
    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }
}

/// Bind an ephemeral loopback port and derive its redirect URI.
///
/// # Errors
///
/// Returns [`CallbackError::Bind`] when the loopback socket cannot be bound or
/// its address cannot be read.
pub async fn bind_loopback() -> Result<CallbackListener, CallbackError> {
    let listener = TcpListener::bind(SocketAddr::from((LOOPBACK, 0)))
        .await
        .map_err(|_| CallbackError::Bind)?;
    let port = listener
        .local_addr()
        .map_err(|_| CallbackError::Bind)?
        .port();
    Ok(CallbackListener {
        redirect_uri: format!("http://127.0.0.1:{port}{CALLBACK_PATH}"),
        listener,
    })
}

/// Wait up to `timeout` for a loopback callback carrying `expected_state`.
///
/// Connections from any address other than exactly `127.0.0.1` are answered
/// with 400 and ignored; the wait continues. The first well-formed loopback
/// request ends the wait, whether it succeeds or is rejected.
///
/// # Errors
///
/// Returns [`CallbackError::Timeout`] when no callback arrives in time, plus
/// the bind, denial, state, shape, and I/O failures of the accepted request.
pub async fn wait_for_code(
    listener: CallbackListener,
    expected_state: &str,
    timeout: Duration,
) -> Result<String, CallbackError> {
    let CallbackListener {
        listener,
        redirect_uri: _,
    } = listener;
    match tokio::time::timeout(timeout, accept_callback(listener, expected_state)).await {
        Ok(result) => result,
        Err(_) => Err(CallbackError::Timeout),
    }
}

/// Accept connections until one arrives from the loopback interface.
async fn accept_callback(
    listener: TcpListener,
    expected_state: &str,
) -> Result<String, CallbackError> {
    loop {
        let (mut stream, peer) = listener.accept().await.map_err(|_| CallbackError::Io)?;
        if peer.ip() != LOOPBACK {
            respond(&mut stream, 400, REJECTED_BODY).await;
            shutdown(&mut stream).await;
            continue;
        }
        return handle_callback(&mut stream, expected_state).await;
    }
}

/// Read one request head and answer it, then close the connection.
async fn handle_callback(
    stream: &mut TcpStream,
    expected_state: &str,
) -> Result<String, CallbackError> {
    let head = read_head(stream).await?;
    let result = parse_request_head(&head, expected_state);
    match &result {
        Ok(_) => respond(stream, 200, SUCCESS_BODY).await,
        Err(_) => respond(stream, 400, REJECTED_BODY).await,
    }
    shutdown(stream).await;
    result
}

/// Read the request head, stopping at `\r\n\r\n` or the byte cap.
///
/// Returns `Malformed` when the cap is reached without a complete head.
async fn read_head(stream: &mut TcpStream) -> Result<Vec<u8>, CallbackError> {
    let mut head = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if head.len() >= MCP_OAUTH_CALLBACK_MAX_BYTES {
            return Err(CallbackError::Malformed);
        }
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|_| CallbackError::Io)?;
        if read == 0 {
            // The peer closed before finishing the head.
            return Err(CallbackError::Malformed);
        }
        let room = MCP_OAUTH_CALLBACK_MAX_BYTES - head.len();
        let take = read.min(room);
        head.extend_from_slice(&chunk[..take]);
        if head.windows(4).any(|window| window == b"\r\n\r\n") {
            return Ok(head);
        }
        if take < read {
            return Err(CallbackError::Malformed);
        }
    }
}

/// Parse the request line of a callback head.
fn parse_request_head(head: &[u8], expected_state: &str) -> Result<String, CallbackError> {
    let line_end = head
        .windows(2)
        .position(|window| window == b"\r\n")
        .ok_or(CallbackError::Malformed)?;
    let line = std::str::from_utf8(&head[..line_end]).map_err(|_| CallbackError::Malformed)?;
    let mut parts = line.split(' ');
    let method = parts.next().ok_or(CallbackError::Malformed)?;
    let target = parts.next().ok_or(CallbackError::Malformed)?;
    let version = parts.next().ok_or(CallbackError::Malformed)?;
    if parts.next().is_some() {
        return Err(CallbackError::Malformed);
    }
    if method != "GET" || !version.starts_with("HTTP/1.") {
        return Err(CallbackError::Malformed);
    }
    let (path, query) = target.split_once('?').ok_or(CallbackError::Malformed)?;
    if path != CALLBACK_PATH {
        return Err(CallbackError::Malformed);
    }
    parse_query(query, expected_state)
}

/// Parse a pasted callback URL, accepting only the loopback redirect.
///
/// # Errors
///
/// Returns [`CallbackError::Malformed`] when the URL is not a loopback
/// callback, [`CallbackError::Denied`] when it carries an `error`, and
/// [`CallbackError::StateMismatch`] when its `state` does not match.
pub fn parse_callback_url(url: &str, expected_state: &str) -> Result<String, CallbackError> {
    let url = reqwest::Url::parse(url).map_err(|_| CallbackError::Malformed)?;
    if url.scheme() != "http" || url.host_str() != Some("127.0.0.1") || url.path() != CALLBACK_PATH
    {
        return Err(CallbackError::Malformed);
    }
    parse_query(url.query().unwrap_or_default(), expected_state)
}

/// Extract the code from callback query parameters.
///
/// An `error` parameter denies the login; a missing, repeated, or mismatched
/// `state` fails the request; the code must appear exactly once and be
/// non-empty.
fn parse_query(query: &str, expected_state: &str) -> Result<String, CallbackError> {
    let mut states = Vec::new();
    let mut codes = Vec::new();
    let mut denied = false;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "state" => states.push(value.into_owned()),
            "code" => codes.push(value.into_owned()),
            "error" => denied = true,
            _ => {}
        }
    }
    if denied {
        return Err(CallbackError::Denied);
    }
    if states.len() != 1 {
        return Err(CallbackError::Malformed);
    }
    if states[0] != expected_state {
        return Err(CallbackError::StateMismatch);
    }
    if codes.len() != 1 || codes[0].is_empty() {
        return Err(CallbackError::Malformed);
    }
    Ok(codes[0].clone())
}

/// Write one HTTP response with a text body.
async fn respond(stream: &mut TcpStream, status: u16, body: &str) {
    let response = format!(
        "HTTP/1.1 {status} {}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        reason(status),
        body.len(),
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
}

/// The reason phrase for a callback response status.
const fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        _ => "Bad Request",
    }
}

/// Close the connection, ignoring an already-closed peer.
async fn shutdown(stream: &mut TcpStream) {
    let _ = stream.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::{CallbackError, parse_callback_url};

    #[test]
    fn a_pasted_callback_url_yields_the_code() {
        let code = parse_callback_url(
            "http://127.0.0.1:1455/callback?code=abc123&state=expected",
            "expected",
        );
        assert_eq!(code, Ok("abc123".to_owned()));
    }

    #[test]
    fn a_pasted_url_from_another_host_is_rejected() {
        for url in [
            "http://localhost:1455/callback?code=abc123&state=expected",
            "http://127.0.0.2:1455/callback?code=abc123&state=expected",
        ] {
            assert_eq!(
                parse_callback_url(url, "expected"),
                Err(CallbackError::Malformed),
                "{url}",
            );
        }
    }

    #[test]
    fn a_pasted_url_with_the_wrong_state_is_rejected() {
        let code = parse_callback_url(
            "http://127.0.0.1:1455/callback?code=abc123&state=other",
            "expected",
        );
        assert_eq!(code, Err(CallbackError::StateMismatch));
    }

    #[test]
    fn an_error_callback_is_denied() {
        let code = parse_callback_url(
            "http://127.0.0.1:1455/callback?error=access_denied&state=expected",
            "expected",
        );
        assert_eq!(code, Err(CallbackError::Denied));
    }
}
