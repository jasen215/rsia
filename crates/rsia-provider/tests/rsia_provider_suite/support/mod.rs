//! Shared helpers for the provider integration tests (spec 32.5).
//!
//! One suite binary compiles every test module, so a helper used by one file
//! looks dead to the others. The allow keeps that from turning into build
//! warnings.

#![allow(dead_code, unused_imports)]

pub mod oauth;
pub mod provider;
pub mod retry_log;
pub mod tracing_capture;

/// The first header matching `name`, compared case-insensitively.
pub fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// Whether any of the OpenRouter app-attribution headers is present.
///
/// The names are spelled the way spec 32.5 §3.4 fixes them, so a test that
/// only checks presence still reads as the contract.
pub fn carries_attribution(headers: &[(String, String)]) -> bool {
    [
        "HTTP-Referer",
        "X-OpenRouter-Title",
        "X-OpenRouter-Categories",
    ]
    .iter()
    .any(|expected| header_value(headers, expected).is_some())
}
