#![allow(dead_code, unused_imports)]
//! OAuth refresh classification and token revocation (spec 137).
//!
//! A refresh posts the stored refresh token and classifies the response into a
//! fixed category; only a transient failure is retried, exactly once. A
//! revocation is a single POST whose failure is the caller's warning.

use rsia_protocol::Timestamp;
use rsia_provider::config::ProviderOAuthConfig;
use rsia_provider::oauth::{
    OAuthError, OAuthTokens, RefreshError, TokenResponse, refresh_tokens, revoke_token,
};

#[path = "support/oauth.rs"]
mod oauth_support;

use oauth_support::{FixedClock, RecordedRequest, ScriptedTokenTransport, error_json, token_json};

const NOW: i64 = 1_700_000_000_000;

fn config() -> ProviderOAuthConfig {
    ProviderOAuthConfig {
        authorization_url: "https://auth.example/authorize".into(),
        token_url: "https://auth.example/token".into(),
        client_id: "rsia".into(),
        scopes: vec!["read".into()],
        device_authorization_url: None,
        revocation_url: None,
    }
}

fn config_with_revocation() -> ProviderOAuthConfig {
    ProviderOAuthConfig {
        revocation_url: Some("https://auth.example/revoke".into()),
        ..config()
    }
}

fn expired() -> OAuthTokens {
    OAuthTokens {
        access_token: "access-1".into(),
        refresh_token: Some("refresh-1".into()),
        expires_at: Timestamp::from_millis(NOW - 1_000),
    }
}

/// The value of one form field, when present.
fn form_field<'a>(form: &'a [(String, String)], key: &str) -> Option<&'a str> {
    form.iter()
        .find(|(field, _)| field == key)
        .map(|(_, value)| value.as_str())
}

/// Assert every recorded request is the expected refresh grant.
///
/// A refresh always posts exactly `grant_type`, `refresh_token`, and
/// `client_id` to the configured token endpoint, whatever the response.
fn assert_refresh_requests(requests: &[RecordedRequest]) {
    for (url, form) in requests {
        assert_eq!(url, "https://auth.example/token");
        assert_eq!(form.len(), 3, "only the three refresh fields are sent");
        assert_eq!(form_field(form, "grant_type"), Some("refresh_token"));
        assert_eq!(form_field(form, "refresh_token"), Some("refresh-1"));
        assert_eq!(form_field(form, "client_id"), Some("rsia"));
    }
}

/// One scripted reply from the token endpoint.
enum Reply {
    /// A response with this status and no body.
    Status(u16),
    /// A 400 response whose body names this `error` code.
    ErrorCode(&'static str),
    /// A response with this status and a body that is not JSON.
    Malformed(u16),
    /// A transport failure before any response.
    Transport,
}

fn reply(scripted: &Reply) -> Result<TokenResponse, OAuthError> {
    match scripted {
        Reply::Status(status) => Ok(TokenResponse {
            status: *status,
            body: Vec::new(),
        }),
        Reply::ErrorCode(code) => Ok(error_json(code)),
        Reply::Malformed(status) => Ok(TokenResponse {
            status: *status,
            body: b"not json".to_vec(),
        }),
        Reply::Transport => Err(OAuthError::Transport),
    }
}

/// One row of the refresh classification table.
struct Case {
    /// How the authorization server answers, in request order.
    script: Vec<Reply>,
    /// The category the refresh must report.
    expected: RefreshError,
    /// How many token requests the refresh must make.
    requests: usize,
    /// A description carried in every assertion message.
    name: &'static str,
}

/// Run one row with a fresh scripted transport and assert its outcome.
async fn assert_case(case: Case) {
    let transport = ScriptedTokenTransport::new(case.script.iter().map(reply).collect::<Vec<_>>());
    let error = refresh_tokens(&config(), &expired(), &transport, &FixedClock(NOW))
        .await
        .expect_err("a rejected refresh reports an error");
    assert_eq!(error, case.expected, "{}", case.name);
    let requests = transport.requests();
    assert_eq!(requests.len(), case.requests, "{}", case.name);
    assert_refresh_requests(&requests);
}

#[tokio::test]
async fn a_successful_refresh_posts_the_refresh_grant_once() {
    let transport = ScriptedTokenTransport::new(vec![Ok(token_json("access-2", None, 3600))]);
    let tokens = expired();
    let refreshed = refresh_tokens(&config(), &tokens, &transport, &FixedClock(NOW))
        .await
        .unwrap();
    assert_eq!(refreshed.access_token, "access-2");
    assert_eq!(refreshed.refresh_token.as_deref(), Some("refresh-1"));
    assert_eq!(refreshed.expires_at.as_millis(), NOW + 3_600_000);
    let requests = transport.requests();
    assert_eq!(requests.len(), 1, "a successful refresh is one request");
    assert_refresh_requests(&requests);
}

#[tokio::test]
async fn permanent_rejections_report_permanent_after_one_request() {
    let cases = [
        Case {
            script: vec![Reply::Status(401)],
            expected: RefreshError::Permanent,
            requests: 1,
            name: "401 unauthorized",
        },
        Case {
            script: vec![Reply::Status(403)],
            expected: RefreshError::Permanent,
            requests: 1,
            name: "403 forbidden",
        },
        Case {
            script: vec![Reply::ErrorCode("invalid_grant")],
            expected: RefreshError::Permanent,
            requests: 1,
            name: "invalid_grant",
        },
        Case {
            script: vec![Reply::ErrorCode("invalid_client")],
            expected: RefreshError::Permanent,
            requests: 1,
            name: "invalid_client",
        },
        Case {
            script: vec![Reply::ErrorCode("unauthorized_client")],
            expected: RefreshError::Permanent,
            requests: 1,
            name: "unauthorized_client",
        },
        Case {
            script: vec![Reply::ErrorCode("invalid_token")],
            expected: RefreshError::Permanent,
            requests: 1,
            name: "invalid_token",
        },
        Case {
            script: vec![Reply::Malformed(400)],
            expected: RefreshError::Permanent,
            requests: 1,
            name: "400 with no parseable error body",
        },
    ];
    for case in cases {
        assert_case(case).await;
    }
}

#[tokio::test]
async fn transient_failures_retry_once_then_report_transient() {
    let cases = [
        Case {
            script: vec![Reply::Status(408), Reply::Status(408)],
            expected: RefreshError::Transient,
            requests: 2,
            name: "408 request timeout",
        },
        Case {
            script: vec![Reply::Status(429), Reply::Status(429)],
            expected: RefreshError::Transient,
            requests: 2,
            name: "429 too many requests",
        },
        Case {
            script: vec![Reply::Status(503), Reply::Status(503)],
            expected: RefreshError::Transient,
            requests: 2,
            name: "503 service unavailable",
        },
        Case {
            script: vec![
                Reply::ErrorCode("server_error"),
                Reply::ErrorCode("server_error"),
            ],
            expected: RefreshError::Transient,
            requests: 2,
            name: "server_error",
        },
        Case {
            script: vec![
                Reply::ErrorCode("temporarily_unavailable"),
                Reply::ErrorCode("temporarily_unavailable"),
            ],
            expected: RefreshError::Transient,
            requests: 2,
            name: "temporarily_unavailable",
        },
        Case {
            script: vec![Reply::Transport, Reply::Transport],
            expected: RefreshError::Transient,
            requests: 2,
            name: "transport failure",
        },
    ];
    for case in cases {
        assert_case(case).await;
    }
}

#[tokio::test]
async fn a_token_without_a_refresh_token_is_unusable() {
    let mut tokens = expired();
    tokens.refresh_token = None;
    let transport = ScriptedTokenTransport::new(vec![]);
    assert_eq!(
        refresh_tokens(&config(), &tokens, &transport, &FixedClock(NOW))
            .await
            .unwrap_err(),
        RefreshError::Unusable
    );
    assert!(transport.requests().is_empty());
}

#[tokio::test]
async fn a_configured_revocation_endpoint_is_posted_to() {
    let transport = ScriptedTokenTransport::new(vec![Ok(TokenResponse {
        status: 200,
        body: Vec::new(),
    })]);
    revoke_token(&config_with_revocation(), "refresh-1", &transport)
        .await
        .unwrap();
    let (url, form) = transport.requests().remove(0);
    assert_eq!(url, "https://auth.example/revoke");
    assert_eq!(form_field(&form, "token"), Some("refresh-1"));
    assert_eq!(form_field(&form, "token_type_hint"), Some("refresh_token"));
    assert_eq!(form_field(&form, "client_id"), Some("rsia"));
}

#[tokio::test]
async fn a_provider_without_a_revocation_endpoint_makes_no_request() {
    let transport = ScriptedTokenTransport::new(vec![]);
    revoke_token(&config(), "refresh-1", &transport)
        .await
        .unwrap();
    assert!(transport.requests().is_empty());
}

#[tokio::test]
async fn a_rejected_revocation_reports_rejected_without_the_response_body() {
    // The description is a stand-in for credential material: the error must
    // reduce the response to a category and never carry the bytes through.
    let body = br#"{"error":"invalid_token","error_description":"secret-value-9f3c"}"#.to_vec();
    let transport = ScriptedTokenTransport::new(vec![Ok(TokenResponse { status: 400, body })]);
    let error = revoke_token(&config_with_revocation(), "refresh-1", &transport)
        .await
        .unwrap_err();
    assert_eq!(error, OAuthError::Rejected);
    assert_eq!(error.as_str(), "rejected");
    let rendered = format!("{error:?}");
    assert!(!rendered.contains("secret-value-9f3c"), "{rendered}");
    assert!(!rendered.contains("invalid_token"), "{rendered}");
}
