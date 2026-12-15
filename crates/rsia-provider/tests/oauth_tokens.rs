#![allow(dead_code, unused_imports)]
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::time::Duration;

use rsia_protocol::Timestamp;
use rsia_provider::oauth::{
    OAuthTokens, REFRESH_SKEW_MS, ReqwestTokenTransport, TokenError, TokenTransport,
    is_token_bundle,
};

fn tokens() -> OAuthTokens {
    OAuthTokens {
        access_token: "access-1".into(),
        refresh_token: Some("refresh-1".into()),
        expires_at: Timestamp::from_millis(1_000_000),
    }
}

#[test]
fn a_bundle_round_trips_with_the_oat1_prefix() {
    let raw = tokens().encode().unwrap();
    assert!(raw.expose().starts_with("oat1:"));
    assert!(is_token_bundle(raw.expose()));
    assert_eq!(OAuthTokens::decode(raw.expose()).unwrap(), tokens());
    assert!(!raw.expose().contains("oat1:oat1:"));
}

#[test]
fn a_missing_refresh_token_stays_absent() {
    let mut value = tokens();
    value.refresh_token = None;
    let raw = value.encode().unwrap();
    assert!(!raw.expose().contains("refresh_token"), "{}", raw.expose());
    assert_eq!(
        OAuthTokens::decode(raw.expose()).unwrap().refresh_token,
        None
    );
}

#[test]
fn a_bundle_never_prints_its_tokens() {
    let rendered = format!("{:?}", tokens());
    assert!(!rendered.contains("access-1"), "{rendered}");
    assert!(!rendered.contains("refresh-1"), "{rendered}");
    assert!(rendered.contains("[redacted]"), "{rendered}");
    assert!(
        rendered.contains("refresh_token_present: true"),
        "{rendered}"
    );
}

#[test]
fn a_token_is_refreshed_at_the_five_minute_boundary() {
    let value = tokens();
    let now = 1_000_000 - REFRESH_SKEW_MS;
    assert!(value.needs_refresh(now));
    assert!(!value.needs_refresh(now - 1));
    assert!(value.needs_refresh(1_000_001));
}

#[test]
fn a_bundle_that_is_not_oat1_is_not_a_bundle() {
    assert!(!is_token_bundle("sk-live"));
    assert_eq!(OAuthTokens::decode("sk-live"), Err(TokenError::Corrupt));
    assert_eq!(OAuthTokens::decode("oat1:{"), Err(TokenError::Corrupt));
}

#[test]
fn an_oversized_bundle_is_rejected() {
    let mut value = tokens();
    value.access_token = "a".repeat(9000);
    // `SecretValue` deliberately has no `PartialEq`; match the error instead.
    assert!(matches!(value.encode(), Err(TokenError::TooLarge)));
}

#[test]
fn an_invalid_token_does_not_encode() {
    // A token that `decode` would reject must not be persisted either, so a
    // stored bundle is always one that reads back.
    let mut value = tokens();
    value.access_token = "not visible\nhere".into();
    assert!(matches!(value.encode(), Err(TokenError::Corrupt)));

    let mut value = tokens();
    value.access_token = "a".repeat(5000);
    assert!(matches!(value.encode(), Err(TokenError::Corrupt)));

    let mut value = tokens();
    value.expires_at = Timestamp::from_millis(-1);
    assert!(matches!(value.encode(), Err(TokenError::Corrupt)));
}

#[test]
fn needs_refresh_saturates_at_extreme_operands() {
    // `i64::MAX - i64::MIN` overflows; saturation must report "no refresh"
    // rather than panic.
    let mut value = tokens();
    value.expires_at = Timestamp::from_millis(i64::MAX);
    assert!(!value.needs_refresh(i64::MIN));
    assert!(value.needs_refresh(i64::MAX));
}

/// One captured HTTP request, as the test server read it.
struct CapturedRequest {
    request_line: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl CapturedRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Bind a loopback listener, answer the first request with `status_line`,
/// `extra_headers`, and `body`, and send the captured request back.
fn serve_once(
    status_line: &str,
    extra_headers: &str,
    body: &str,
) -> (String, mpsc::Receiver<CapturedRequest>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let address = listener.local_addr().expect("read listener address");
    let (sender, receiver) = mpsc::channel();
    let status_line = status_line.to_owned();
    let extra_headers = extra_headers.to_owned();
    let body = body.to_owned();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept one request");
        let captured = read_request(&stream);
        let response = format!(
            "{status_line}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n{extra_headers}\r\n{body}",
            body.len()
        );
        stream
            .write_all(response.as_bytes())
            .expect("write response");
        stream.flush().expect("flush response");
        sender.send(captured).expect("send captured request");
    });
    (format!("http://{address}/token"), receiver)
}

fn read_request(stream: &TcpStream) -> CapturedRequest {
    let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
    let mut request_line = String::new();
    reader
        .read_line(&mut request_line)
        .expect("read request line");
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).expect("read header line");
        if line == "\r\n" || line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
        }
    }
    let length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0; length];
    reader.read_exact(&mut body).expect("read request body");
    CapturedRequest {
        request_line,
        headers,
        body: String::from_utf8(body).expect("utf-8 request body"),
    }
}

#[tokio::test]
async fn the_transport_posts_the_form_and_returns_a_400_body() {
    let response_body = r#"{"error":"invalid_grant"}"#;
    let (url, captured) = serve_once("HTTP/1.1 400 Bad Request", "", response_body);
    let transport = ReqwestTokenTransport::new().expect("build transport");
    let fields = vec![
        ("grant_type".to_owned(), "authorization_code".to_owned()),
        ("code".to_owned(), "abc 123".to_owned()),
    ];

    let response = transport
        .post_form(&url, &fields)
        .await
        .expect("non-2xx is returned as data");
    assert_eq!(response.status, 400);
    assert_eq!(response.body, response_body.as_bytes());
    assert!(!response.is_success());

    let request = captured
        .recv_timeout(Duration::from_secs(5))
        .expect("server saw the request");
    assert_eq!(request.request_line.trim_end(), "POST /token HTTP/1.1");
    assert_eq!(
        request.header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
    assert_eq!(request.header("accept"), Some("application/json"));
    assert_eq!(request.header("accept-encoding"), Some("identity"));
    assert_eq!(request.body, "grant_type=authorization_code&code=abc+123");
}

#[test]
fn the_transport_does_not_follow_a_redirect() {
    let target = TcpListener::bind("127.0.0.1:0").expect("bind redirect target");
    target
        .set_nonblocking(true)
        .expect("make redirect target non-blocking");
    let target_address = target.local_addr().expect("read redirect target address");
    let location = format!("location: http://{target_address}/token\r\n");
    let (url, captured) = serve_once("HTTP/1.1 307 Temporary Redirect", &location, "");
    let transport = ReqwestTokenTransport::new().expect("build transport");
    let fields = vec![("code".to_owned(), "secret-code".to_owned())];

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build runtime");
    let response = runtime
        .block_on(transport.post_form(&url, &fields))
        .expect("the redirect response is returned as data");
    assert_eq!(response.status, 307);
    assert!(response.body.is_empty());
    captured
        .recv_timeout(Duration::from_secs(5))
        .expect("server saw the request");

    // Give a wrongly-followed redirect a chance to arrive, then assert the
    // target saw nothing. The listener is non-blocking, so this never hangs.
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        target.accept().is_err(),
        "the redirect target must receive no request"
    );
}
