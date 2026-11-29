//! JSON frame parsing and error mapping for the stream layer.

use rsia_extension::{ProviderError, ProviderFailure};
use serde_json::Value;

use crate::classify::{classify_overflow, classify_quota};

pub(super) enum ParseFailure {
    Partial,
    Invalid,
}

pub(super) fn parse_values(payload: &str) -> Result<Vec<Value>, ParseFailure> {
    match parse_all(payload) {
        Some(values) if !values.is_empty() => Ok(values),
        Some(_) => Ok(Vec::new()),
        None => {
            if payload.contains('\n') {
                let mut values = Vec::new();
                for line in payload.lines().filter(|line| !line.trim().is_empty()) {
                    let one = parse_all(line).ok_or(ParseFailure::Invalid)?;
                    values.extend(one);
                }
                if values.is_empty() {
                    return Err(ParseFailure::Invalid);
                }
                return Ok(values);
            }
            if payload.trim_start().starts_with('{') && unbalanced(payload) {
                Err(ParseFailure::Partial)
            } else {
                Err(ParseFailure::Invalid)
            }
        }
    }
}

fn parse_all(payload: &str) -> Option<Vec<Value>> {
    let mut values = Vec::new();
    let stream = serde_json::Deserializer::from_str(payload).into_iter::<Value>();
    for value in stream {
        match value {
            Ok(value) => values.push(value),
            Err(_) => return None,
        }
    }
    Some(values)
}

fn unbalanced(payload: &str) -> bool {
    let mut depth = 0i32;
    let mut in_string = false;
    let mut escaped = false;
    for ch in payload.chars() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' | '[' => depth += 1,
            '}' | ']' => depth -= 1,
            _ => {}
        }
    }
    depth > 0
}

pub(super) fn stream_error(error: &Value) -> ProviderError {
    let code = error
        .get("code")
        .or_else(|| error.get("status"))
        .and_then(|code| {
            code.as_u64()
                .map(|code| code as u16)
                .or_else(|| code.as_str().and_then(|code| code.parse().ok()))
        });
    // Serializing the value once lets a marker in a string or object `code` or
    // `message` match. A cancelled quota often quotes the context length it
    // reported, so quota is checked before overflow; 401/403 had first refusal.
    let text = error.to_string();
    match code {
        Some(401 | 403) => ProviderError::ProviderAuthError,
        _ if classify_quota(&text) => ProviderError::Classified {
            failure: ProviderFailure::QuotaExceeded,
            retry_after_ms: None,
        },
        _ if classify_overflow(&text) => ProviderError::ContextOverflow,
        _ => ProviderError::StreamError,
    }
}

pub(super) fn now_millis() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}
