//! The public product facts every outbound provider request may carry
//! (spec 32.5).

use rsia_core::context::model_limits::host_of;

/// The project's public site. `None` until a repository or documentation site
/// is live: that is the whole feature switch, and setting it is one commit.
pub const SITE_URL: Option<&str> = None;

/// The application name OpenRouter shows on the app page.
pub const APP_TITLE: &str = "RSIA";

/// The one category this product declares; OpenRouter recognizes two and
/// silently drops the rest, so a single value touches no edge.
pub const APP_CATEGORIES: &str = "personal-agent";

const _: () = {
    if let Some(url) = SITE_URL {
        assert!(
            site_url_is_valid(url),
            "SITE_URL must be an https URL without parentheses or control characters"
        );
    }
};

/// `rsia/{version}`, plus the RFC 9110 §10.1.5 comment when a site URL exists.
#[must_use]
pub fn user_agent(site_url: Option<&str>) -> String {
    let version = env!("CARGO_PKG_VERSION");
    match site_url {
        Some(url) => format!("rsia/{version} (+{url})"),
        None => format!("rsia/{version}"),
    }
}

/// Whether `url` can sit inside a `User-Agent` comment: `https://` prefix with
/// something after it, no `(` `)`, no control character (RFC 9110 §10.1.5).
///
/// A `const fn` so the `SITE_URL` assertion above runs at compile time; byte
/// comparison because the string methods are not const.
const fn site_url_is_valid(url: &str) -> bool {
    const PREFIX: &[u8] = b"https://";
    let bytes = url.as_bytes();
    if bytes.len() <= PREFIX.len() {
        return false;
    }
    let mut index = 0;
    while index < PREFIX.len() {
        if bytes[index] != PREFIX[index] {
            return false;
        }
        index += 1;
    }
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'(' || byte == b')' || byte.is_ascii_control() {
            return false;
        }
        index += 1;
    }
    true
}

/// Whether `base_url`'s host is `openrouter.ai` or a subdomain of it.
#[must_use]
pub fn is_openrouter_endpoint(base_url: &str) -> bool {
    let host = host_of(base_url).to_ascii_lowercase();
    host == "openrouter.ai" || host.ends_with(".openrouter.ai")
}

/// The OpenRouter app-attribution headers for this endpoint: empty for every
/// other endpoint and while no site URL exists.
#[must_use]
pub fn attribution_headers(base_url: &str, site_url: Option<&str>) -> Vec<(String, String)> {
    let Some(url) = site_url else {
        return Vec::new();
    };
    if !is_openrouter_endpoint(base_url) {
        return Vec::new();
    }
    vec![
        ("HTTP-Referer".to_string(), url.to_string()),
        ("X-OpenRouter-Title".to_string(), APP_TITLE.to_string()),
        (
            "X-OpenRouter-Categories".to_string(),
            APP_CATEGORIES.to_string(),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_agent_comment_appears_only_with_a_site_url() {
        let version = env!("CARGO_PKG_VERSION");
        assert_eq!(user_agent(None), format!("rsia/{version}"));
        assert_eq!(
            user_agent(Some("https://rsia.dev")),
            format!("rsia/{version} (+https://rsia.dev)")
        );
    }

    #[test]
    fn openrouter_hosts_are_recognized_by_suffix() {
        for (base_url, expected) in [
            ("https://openrouter.ai/api/v1", true),
            ("https://OPENROUTER.AI/api/v1", true),
            ("https://api.openrouter.ai/v1", true),
            ("https://openrouter.ai:443/api/v1", true),
            ("https://openrouter.ai/api/v1/chat/completions", true),
            ("https://openrouter.ai.evil.com/v1", false),
            ("https://notopenrouter.ai/v1", false),
            ("https://api.deepseek.com/v1", false),
            ("http://127.0.0.1:11434/v1", false),
            ("", false),
        ] {
            assert_eq!(is_openrouter_endpoint(base_url), expected, "{base_url}");
        }
    }

    #[test]
    fn attribution_headers_name_the_app_only_for_openrouter() {
        let site = Some("https://rsia.dev");
        assert_eq!(
            attribution_headers("https://openrouter.ai/api/v1", site),
            vec![
                ("HTTP-Referer".to_string(), "https://rsia.dev".to_string()),
                ("X-OpenRouter-Title".to_string(), "RSIA".to_string()),
                (
                    "X-OpenRouter-Categories".to_string(),
                    "personal-agent".to_string()
                ),
            ]
        );
        assert!(attribution_headers("https://api.deepseek.com/v1", site).is_empty());
        assert!(attribution_headers("https://openrouter.ai/api/v1", None).is_empty());
    }

    #[test]
    fn a_site_url_must_be_a_bare_https_url() {
        assert!(site_url_is_valid("https://rsia.dev"));
        assert!(site_url_is_valid("https://example.test/rsia"));
        assert!(!site_url_is_valid("http://rsia.dev"));
        assert!(!site_url_is_valid("https://rsia.dev/(draft)"));
        assert!(!site_url_is_valid("https://rsia.dev\n"));
        assert!(!site_url_is_valid("https://"));
    }
}
