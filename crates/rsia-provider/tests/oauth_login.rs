#![allow(dead_code, unused_imports)]
//! Authorization-code and device-code login (spec 137).
//!
//! Every test drives `login` through the shared doubles: a recording prompter,
//! a scripted token transport, and a fixed clock. No network is touched except
//! the loopback callback the login itself binds.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rsia_provider::config::ProviderOAuthConfig;
use rsia_provider::oauth::{CallbackError, LOGIN_TIMEOUT, LoginError, LoginFlow, login};
use sha2::{Digest, Sha256};

#[path = "support/oauth.rs"]
mod oauth_support;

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

fn config_with_device() -> ProviderOAuthConfig {
    ProviderOAuthConfig {
        device_authorization_url: Some("https://auth.example/device".into()),
        ..config()
    }
}

#[tokio::test]
async fn an_authorization_code_login_uses_pkce_and_the_loopback_callback() {
    let oauth = config();
    let prompter = std::sync::Arc::new(oauth_support::RecordingPrompter::default());
    let transport = std::sync::Arc::new(oauth_support::ScriptedTokenTransport::new(vec![Ok(
        oauth_support::token_json("access-1", Some("refresh-1"), 3600),
    )]));
    let clock = std::sync::Arc::new(oauth_support::FixedClock(1_700_000_000_000));
    let flow = tokio::spawn({
        let oauth = oauth.clone();
        let prompter = std::sync::Arc::clone(&prompter);
        let transport = std::sync::Arc::clone(&transport);
        let clock = std::sync::Arc::clone(&clock);
        async move {
            login(
                &oauth,
                LoginFlow::AuthorizationCode,
                prompter.as_ref(),
                transport.as_ref(),
                clock.as_ref(),
                LOGIN_TIMEOUT,
            )
            .await
        }
    });
    let url = prompter.wait_for_url().await;
    let parsed = reqwest::Url::parse(&url).unwrap();
    let query = |name: &str| {
        parsed
            .query_pairs()
            .find(|(key, _)| key == name)
            .unwrap()
            .1
            .into_owned()
    };
    assert_eq!(query("code_challenge_method"), "S256");
    let challenge = query("code_challenge");
    reqwest::Client::new()
        .get(format!(
            "{}?code=code-1&state={}",
            query("redirect_uri"),
            query("state")
        ))
        .send()
        .await
        .unwrap();
    let tokens = flow.await.unwrap().unwrap();
    assert_eq!(tokens.access_token, "access-1");
    assert_eq!(tokens.refresh_token.as_deref(), Some("refresh-1"));
    assert_eq!(tokens.expires_at.as_millis(), 1_700_000_000_000 + 3_600_000);
    let (url, form) = transport.requests().remove(0);
    assert_eq!(url, "https://auth.example/token");
    assert!(
        form.iter()
            .any(|(k, v)| k == "grant_type" && v == "authorization_code")
    );
    assert!(form.iter().any(|(k, v)| k == "code" && v == "code-1"));
    let verifier = form
        .iter()
        .find(|(k, _)| k == "code_verifier")
        .map(|(_, v)| v.clone())
        .unwrap();
    assert_eq!(
        URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
        challenge,
        "the code_verifier does not hash to the advertised challenge"
    );
}

#[tokio::test(start_paused = true)]
async fn a_device_login_polls_until_the_token_arrives() {
    let oauth = config_with_device();
    let prompter = std::sync::Arc::new(oauth_support::RecordingPrompter::default());
    let transport = std::sync::Arc::new(oauth_support::ScriptedTokenTransport::new(vec![
        Ok(oauth_support::device_json(
            "device-1",
            "ABCD",
            "https://auth.example/device",
            600,
            1,
        )),
        Ok(oauth_support::error_json("authorization_pending")),
        Ok(oauth_support::token_json(
            "access-2",
            Some("refresh-2"),
            3600,
        )),
    ]));
    let clock = std::sync::Arc::new(oauth_support::FixedClock(1_700_000_000_000));
    let tokens = login(
        &oauth,
        LoginFlow::Device,
        prompter.as_ref(),
        transport.as_ref(),
        clock.as_ref(),
        LOGIN_TIMEOUT,
    )
    .await
    .unwrap();
    assert_eq!(tokens.access_token, "access-2");
    assert_eq!(prompter.devices.lock().unwrap().len(), 1);
    let requests = transport.requests();
    assert_eq!(requests.len(), 3);
    let (url, form) = &requests[0];
    assert_eq!(url, "https://auth.example/device");
    assert!(form.iter().any(|(k, v)| k == "client_id" && v == "rsia"));
    for (url, form) in &requests[1..] {
        assert_eq!(url, "https://auth.example/token");
        assert!(
            form.iter()
                .any(|(k, v)| k == "grant_type"
                    && v == "urn:ietf:params:oauth:grant-type:device_code")
        );
        assert!(
            form.iter()
                .any(|(k, v)| k == "device_code" && v == "device-1")
        );
        assert!(form.iter().any(|(k, v)| k == "client_id" && v == "rsia"));
    }
}

#[tokio::test(start_paused = true)]
async fn a_device_login_accepts_any_2xx_token_response() {
    let oauth = config_with_device();
    let mut created = oauth_support::token_json("access-3", None, 3600);
    created.status = 201;
    let transport = oauth_support::ScriptedTokenTransport::new(vec![
        Ok(oauth_support::device_json(
            "device-1",
            "ABCD",
            "https://auth.example/device",
            600,
            1,
        )),
        Ok(created),
    ]);
    let tokens = login(
        &oauth,
        LoginFlow::Device,
        &oauth_support::NoPrompter,
        &transport,
        &oauth_support::FixedClock(0),
        LOGIN_TIMEOUT,
    )
    .await
    .unwrap();
    assert_eq!(tokens.access_token, "access-3");
}

#[tokio::test(start_paused = true)]
async fn a_device_slow_down_grows_the_wait_by_five_seconds_and_caps_at_sixty() {
    let oauth = config_with_device();
    let mut responses = vec![Ok(oauth_support::device_json(
        "device-1",
        "ABCD",
        "https://auth.example/device",
        600,
        1,
    ))];
    // Twelve `slow_down`s walk the interval 1, 6, 11, ... 56, then 61 capped
    // to 60; the final poll then returns a token.
    responses.extend((0..12).map(|_| Ok(oauth_support::error_json("slow_down"))));
    responses.push(Ok(oauth_support::token_json("access-4", None, 3600)));
    let transport = oauth_support::ScriptedTokenTransport::new(responses);
    let start = tokio::time::Instant::now();
    let tokens = login(
        &oauth,
        LoginFlow::Device,
        &oauth_support::NoPrompter,
        &transport,
        &oauth_support::FixedClock(0),
        Duration::from_secs(600),
    )
    .await
    .unwrap();
    assert_eq!(tokens.access_token, "access-4");
    // 1+6+11+16+21+26+31+36+41+46+51+56+60: the last wait is 60, not 61.
    assert_eq!(start.elapsed(), Duration::from_secs(402));
    assert_eq!(transport.requests().len(), 14);
}

#[tokio::test(start_paused = true)]
async fn a_device_access_denied_is_denied() {
    let oauth = config_with_device();
    let transport = oauth_support::ScriptedTokenTransport::new(vec![
        Ok(oauth_support::device_json(
            "device-1",
            "ABCD",
            "https://auth.example/device",
            600,
            1,
        )),
        Ok(oauth_support::error_json("access_denied")),
    ]);
    let error = login(
        &oauth,
        LoginFlow::Device,
        &oauth_support::NoPrompter,
        &transport,
        &oauth_support::FixedClock(0),
        LOGIN_TIMEOUT,
    )
    .await
    .unwrap_err();
    assert_eq!(error, LoginError::Denied);
    assert_eq!(transport.requests().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_device_expired_token_is_a_timeout() {
    let oauth = config_with_device();
    let transport = oauth_support::ScriptedTokenTransport::new(vec![
        Ok(oauth_support::device_json(
            "device-1",
            "ABCD",
            "https://auth.example/device",
            600,
            1,
        )),
        Ok(oauth_support::error_json("expired_token")),
    ]);
    let error = login(
        &oauth,
        LoginFlow::Device,
        &oauth_support::NoPrompter,
        &transport,
        &oauth_support::FixedClock(0),
        LOGIN_TIMEOUT,
    )
    .await
    .unwrap_err();
    assert_eq!(error, LoginError::Timeout);
    assert_eq!(transport.requests().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_device_deadline_rejects_a_token_returned_after_it() {
    let oauth = config_with_device();
    let transport = oauth_support::ScriptedTokenTransport::new(vec![
        Ok(oauth_support::device_json(
            "device-1",
            "ABCD",
            "https://auth.example/device",
            600,
            1,
        )),
        Ok(oauth_support::error_json("authorization_pending")),
        Ok(oauth_support::error_json("authorization_pending")),
        // Would be consumed by a third poll, which the deadline must forbid.
        Ok(oauth_support::token_json("access-5", None, 3600)),
    ]);
    let start = tokio::time::Instant::now();
    let error = login(
        &oauth,
        LoginFlow::Device,
        &oauth_support::NoPrompter,
        &transport,
        &oauth_support::FixedClock(0),
        Duration::from_secs(3),
    )
    .await
    .unwrap_err();
    assert_eq!(error, LoginError::Timeout);
    // The sleep is bounded by the remaining time, not the full interval.
    assert_eq!(start.elapsed(), Duration::from_secs(3));
    // Authorize plus two in-deadline polls; no poll after the deadline.
    assert_eq!(transport.requests().len(), 3);
}

#[tokio::test]
async fn a_device_login_without_an_endpoint_is_unsupported() {
    let mut oauth = config();
    oauth.device_authorization_url = None;
    let error = login(
        &oauth,
        LoginFlow::Device,
        &oauth_support::NoPrompter,
        &oauth_support::NoTransport,
        &oauth_support::FixedClock(0),
        LOGIN_TIMEOUT,
    )
    .await
    .unwrap_err();
    assert_eq!(error.as_str(), "unsupported");
}

#[tokio::test]
async fn a_callback_with_the_wrong_state_is_rejected() {
    let oauth = config();
    let prompter = std::sync::Arc::new(oauth_support::RecordingPrompter::default());
    let transport = std::sync::Arc::new(oauth_support::ScriptedTokenTransport::new(vec![]));
    let clock = std::sync::Arc::new(oauth_support::FixedClock(1_700_000_000_000));
    let flow = tokio::spawn({
        let oauth = oauth.clone();
        let prompter = std::sync::Arc::clone(&prompter);
        let transport = std::sync::Arc::clone(&transport);
        let clock = std::sync::Arc::clone(&clock);
        async move {
            login(
                &oauth,
                LoginFlow::AuthorizationCode,
                prompter.as_ref(),
                transport.as_ref(),
                clock.as_ref(),
                LOGIN_TIMEOUT,
            )
            .await
        }
    });
    let url = prompter.wait_for_url().await;
    let parsed = reqwest::Url::parse(&url).unwrap();
    let query = |name: &str| {
        parsed
            .query_pairs()
            .find(|(key, _)| key == name)
            .unwrap()
            .1
            .into_owned()
    };
    reqwest::Client::new()
        .get(format!("{}?code=code-1&state=wrong", query("redirect_uri")))
        .send()
        .await
        .unwrap();
    let error = flow.await.unwrap().unwrap_err();
    assert_eq!(error, LoginError::Callback(CallbackError::StateMismatch));
    assert!(transport.requests().is_empty());
}

#[tokio::test]
async fn a_login_timeout_returns_no_tokens() {
    let oauth = config();
    let transport = oauth_support::ScriptedTokenTransport::new(vec![]);
    let clock = oauth_support::FixedClock(1_700_000_000_000);
    let error = login(
        &oauth,
        LoginFlow::AuthorizationCode,
        &oauth_support::NoPrompter,
        &transport,
        &clock,
        Duration::from_millis(50),
    )
    .await
    .unwrap_err();
    assert_eq!(error, LoginError::Callback(CallbackError::Timeout));
    assert!(transport.requests().is_empty());
}
