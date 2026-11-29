//! PKCE verifier/challenge pairs, random state, and the authorization URL.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

use super::OAuthError;

/// The number of random bytes behind every generated token.
const RANDOM_BYTES: usize = 32;
/// A verifier or state is 43 URL-safe base64 characters.
#[cfg(test)]
const RANDOM_CHARS: usize = 43;

/// Random generation failed at the operating system boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RandomFailure;

/// A PKCE verifier and the S256 challenge derived from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pkce {
    /// The secret sent only on the token request.
    pub verifier: String,
    /// `base64url(SHA-256(verifier))`, sent on the authorization request.
    pub challenge: String,
}

/// Generate a verifier and its S256 challenge.
///
/// # Errors
///
/// Returns [`RandomFailure`] when the operating system random source fails.
pub fn pkce_pair() -> Result<Pkce, RandomFailure> {
    let verifier = random_token()?;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    Ok(Pkce {
        verifier,
        challenge,
    })
}

/// Generate a random `state` value.
///
/// # Errors
///
/// Returns [`RandomFailure`] when the operating system random source fails.
pub fn random_state() -> Result<String, RandomFailure> {
    random_token()
}

/// Generate a random login identifier.
///
/// # Errors
///
/// Returns [`RandomFailure`] when the operating system random source fails.
pub fn random_login_id() -> Result<String, RandomFailure> {
    random_token()
}

/// 32 random bytes as URL-safe base64 without padding.
///
/// # Errors
///
/// Returns [`RandomFailure`] when the operating system random source fails.
fn random_token() -> Result<String, RandomFailure> {
    let mut bytes = [0u8; RANDOM_BYTES];
    getrandom::fill(&mut bytes).map_err(|_| RandomFailure)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// The parameters appended to an authorization endpoint.
pub struct AuthorizeParams<'a> {
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub state: &'a str,
    pub code_challenge: &'a str,
    pub resource: Option<&'a str>,
    pub scope: Option<&'a str>,
}

/// Build the authorization URL for `base`.
///
/// # Errors
///
/// Returns [`OAuthError::Protocol`] when `base` is not an absolute URL.
pub fn authorize_url(base: &str, params: &AuthorizeParams<'_>) -> Result<String, OAuthError> {
    let mut url = reqwest::Url::parse(base).map_err(|_| OAuthError::Protocol)?;
    {
        let mut query = url.query_pairs_mut();
        query
            .append_pair("response_type", "code")
            .append_pair("client_id", params.client_id)
            .append_pair("redirect_uri", params.redirect_uri)
            .append_pair("code_challenge", params.code_challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", params.state);
        if let Some(resource) = params.resource {
            query.append_pair("resource", resource);
        }
        if let Some(scope) = params.scope {
            query.append_pair("scope", scope);
        }
    }
    Ok(url.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s256(value: &str) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(value.as_bytes()))
    }

    #[test]
    fn pkce_challenge_is_s256_of_the_verifier() {
        let pair = pkce_pair().expect("random source available");
        assert_eq!(pair.verifier.len(), RANDOM_CHARS);
        assert_eq!(pair.challenge, s256(&pair.verifier));
    }

    #[test]
    fn two_pairs_differ_and_states_are_43_chars() {
        let first = pkce_pair().expect("random source available");
        let second = pkce_pair().expect("random source available");
        assert_ne!(first.verifier, second.verifier);
        assert_ne!(first.challenge, second.challenge);

        let state_a = random_state().expect("random source available");
        let state_b = random_state().expect("random source available");
        assert_ne!(state_a, state_b);
        assert_eq!(state_a.len(), RANDOM_CHARS);

        let login_a = random_login_id().expect("random source available");
        let login_b = random_login_id().expect("random source available");
        assert_ne!(login_a, login_b);
        assert_eq!(login_a.len(), RANDOM_CHARS);

        for value in [&state_a, &login_a, &first.verifier] {
            assert!(
                value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
                "{value} contains a non URL-safe character"
            );
        }
    }

    fn query_of(url: &str) -> Vec<(String, String)> {
        reqwest::Url::parse(url)
            .expect("authorization URL parses")
            .query_pairs()
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect()
    }

    #[test]
    fn the_authorization_url_carries_every_required_parameter() {
        let params = AuthorizeParams {
            client_id: "client-1",
            redirect_uri: "http://127.0.0.1:7777/callback",
            state: "state-1",
            code_challenge: "challenge-1",
            resource: Some("https://mcp.example.com"),
            scope: None,
        };
        let url = authorize_url("https://auth.example.com/authorize", &params)
            .expect("absolute base URL");
        let query = query_of(&url);

        let keys: Vec<&str> = query.iter().map(|(key, _)| key.as_str()).collect();
        assert_eq!(keys.len(), 7);
        for key in [
            "response_type",
            "client_id",
            "redirect_uri",
            "code_challenge",
            "code_challenge_method",
            "state",
            "resource",
        ] {
            assert!(keys.contains(&key), "missing {key}");
        }
        assert!(!keys.contains(&"scope"));

        let value = |key: &str| {
            query
                .iter()
                .find(|(candidate, _)| candidate == key)
                .map(|(_, value)| value.as_str())
                .expect("key present")
        };
        assert_eq!(value("response_type"), "code");
        assert_eq!(value("client_id"), "client-1");
        assert_eq!(value("redirect_uri"), "http://127.0.0.1:7777/callback");
        assert_eq!(value("code_challenge"), "challenge-1");
        assert_eq!(value("code_challenge_method"), "S256");
        assert_eq!(value("state"), "state-1");
        assert_eq!(value("resource"), "https://mcp.example.com");
    }

    #[test]
    fn scope_is_appended_only_when_present() {
        let params = AuthorizeParams {
            client_id: "client-1",
            redirect_uri: "http://127.0.0.1:7777/callback",
            state: "state-1",
            code_challenge: "challenge-1",
            resource: Some("https://mcp.example.com"),
            scope: Some("read write"),
        };
        let url = authorize_url("https://auth.example.com/authorize", &params)
            .expect("absolute base URL");

        // `Url` serializes the query form-encoded, so a space becomes `+`.
        let raw_query = reqwest::Url::parse(&url)
            .expect("authorization URL parses")
            .query()
            .expect("query present")
            .to_owned();
        assert!(
            raw_query.contains("scope=read+write"),
            "unexpected scope encoding: {raw_query}"
        );
        assert_eq!(
            query_of(&url)
                .iter()
                .find(|(key, _)| key == "scope")
                .map(|(_, value)| value.as_str()),
            Some("read write")
        );
    }

    #[test]
    fn the_authorization_url_omits_resource_when_absent() {
        let url = authorize_url(
            "https://auth.example/authorize",
            &AuthorizeParams {
                client_id: "cid",
                redirect_uri: "http://127.0.0.1:9/callback",
                state: "s",
                code_challenge: "c",
                resource: None,
                scope: Some("read"),
            },
        )
        .unwrap();
        assert!(!url.contains("resource="), "{url}");
        assert!(url.contains("scope=read"), "{url}");
    }

    #[test]
    fn a_relative_base_is_a_protocol_error() {
        let params = AuthorizeParams {
            client_id: "client-1",
            redirect_uri: "http://127.0.0.1:7777/callback",
            state: "state-1",
            code_challenge: "challenge-1",
            resource: Some("https://mcp.example.com"),
            scope: None,
        };
        assert_eq!(
            authorize_url("/authorize", &params),
            Err(OAuthError::Protocol)
        );
    }
}
