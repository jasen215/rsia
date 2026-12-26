//! Security request canonical digest (spec 317.1 §3.2).
//!
//! 315.2 consumes this one implementation to verify `request_digest`; 317.1
//! owns request normalization and reuses this function instead of duplicating
//! the algorithm.

use rsia_protocol::security::{RequestDigest, ResourceSelector, SecurityRequest};
use serde_json::{Value, json};

use super::normalize_path;
use crate::context::canonical::CanonicalEncoder;
use crate::context::canonical_json;

/// v1 request schema version folded into the digest.
pub const REQUEST_SCHEMA_VERSION_V1: u32 = 1;
/// Domain prefix of the security request digest.
pub const SECURITY_REQUEST_DIGEST_PREFIX: &str = "rsia.security.request/v1";
/// Maximum number of effects in one request.
pub const MAX_REQUIRED_EFFECTS: usize = 32;
/// Byte cap of the canonical request JSON.
pub const MAX_CANONICAL_REQUEST_BYTES: usize = 65_536;

/// Why the canonical request digest refused the request (fail closed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestDigestError {
    /// An effect cannot be normalized (relative path, control character).
    InvalidEffect,
    /// A count or byte cap in 317.1 §3.2 was exceeded.
    LimitExceeded { field: &'static str, limit: usize },
    /// The canonical value could not be encoded as JSON.
    Unencodable,
}

/// Recompute the canonical digest over the request facts (317.1 §3.2).
///
/// `request_id` and `snapshot_id` are excluded; the digest covers the schema
/// version, subject, authorizer, execution surface, session binding and the
/// canonically sorted `required_effects`.
pub fn request_digest(request: &SecurityRequest) -> Result<RequestDigest, RequestDigestError> {
    if request.required_effects.len() > MAX_REQUIRED_EFFECTS {
        return Err(RequestDigestError::LimitExceeded {
            field: "required_effects",
            limit: MAX_REQUIRED_EFFECTS,
        });
    }
    let cwd = normalize_path(&request.session_binding.cwd)
        .map_err(|_| RequestDigestError::InvalidEffect)?;
    if has_control(&cwd) {
        return Err(RequestDigestError::InvalidEffect);
    }
    let mut effects: Vec<Value> = Vec::with_capacity(request.required_effects.len());
    for effect in &request.required_effects {
        let resource = match &effect.resource {
            ResourceSelector::Path { path, access } => {
                let path = normalize_path(path).map_err(|_| RequestDigestError::InvalidEffect)?;
                if has_control(&path) {
                    return Err(RequestDigestError::InvalidEffect);
                }
                json!({"type": "path", "path": path, "access": access})
            }
            ResourceSelector::Command { argv } => {
                if argv.iter().any(|arg| has_control(arg)) {
                    return Err(RequestDigestError::InvalidEffect);
                }
                json!({"type": "command", "argv": argv})
            }
        };
        effects.push(json!({"action": effect.action, "resource": resource}));
    }
    effects.sort_by_cached_key(canonical_json);
    let session_binding = json!({
        "approval_root": request.session_binding.approval_root,
        "workspace_id": request.session_binding.workspace_id,
        "cwd": cwd,
    });
    let value = json!({
        "request_schema_version": REQUEST_SCHEMA_VERSION_V1,
        "subject": request.subject,
        "authorizer": request.authorizer,
        "execution_surface": request.execution_surface,
        "session_binding": session_binding,
        "required_effects": effects,
    });
    let json = canonical_json(&value);
    if json.len() > MAX_CANONICAL_REQUEST_BYTES {
        return Err(RequestDigestError::LimitExceeded {
            field: "canonical_json",
            limit: MAX_CANONICAL_REQUEST_BYTES,
        });
    }
    let mut encoder = CanonicalEncoder::new();
    encoder.bytes(json.as_bytes());
    Ok(encoder.finish(SECURITY_REQUEST_DIGEST_PREFIX))
}

fn has_control(text: &str) -> bool {
    text.chars().any(char::is_control)
}
