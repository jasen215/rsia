//! The seam error types: exact operator- and client-facing strings.

use std::error::Error;

use rsia_extension::{
    ContextError, ContributorId, DisposeError, ProviderError, ProviderFailure, RegistrationError,
    RegistrationKind, SandboxError, SinkClosed, ToolError,
};

fn is_error<E: Error + Send + Sync + 'static>(error: &E) -> String {
    error.to_string()
}

#[test]
fn tool_error_display() {
    assert_eq!(ToolError::ToolNotFound.to_string(), "tool not found");
    assert_eq!(
        ToolError::InvalidParams {
            field: "path".to_owned(),
            message: "must be absolute".to_owned(),
        }
        .to_string(),
        "invalid params: `path`: must be absolute"
    );
    assert_eq!(is_error(&ToolError::Conflict), "tool conflict");
    assert_eq!(ToolError::Degraded.to_string(), "tool degraded");
    assert_eq!(ToolError::InternalError.to_string(), "tool internal error");
    assert_eq!(ToolError::ToolTimeout.to_string(), "tool timeout");
    assert_eq!(ToolError::Cancelled.to_string(), "tool cancelled");
    assert_eq!(
        ToolError::SandboxUnavailable.to_string(),
        "tool sandbox unavailable"
    );
}

#[test]
fn provider_error_display() {
    assert_eq!(
        ProviderError::ProviderUnavailable.to_string(),
        "provider unavailable"
    );
    assert_eq!(ProviderError::Aborted.to_string(), "provider aborted");
    assert_eq!(
        ProviderError::ProviderTimeout.to_string(),
        "provider timeout"
    );
    assert_eq!(
        ProviderError::ProviderAuthError.to_string(),
        "provider authentication failed"
    );
    assert_eq!(
        ProviderError::ProviderCapability.to_string(),
        "provider capability unsupported"
    );
    assert_eq!(
        ProviderError::InternalError.to_string(),
        "provider internal error"
    );
    assert_eq!(
        ProviderError::StreamInterrupted.to_string(),
        "provider stream ended without a terminal frame"
    );
    assert_eq!(
        ProviderError::StreamError.to_string(),
        "provider reported an error mid-stream"
    );
    assert_eq!(
        ProviderError::DecodeError.to_string(),
        "provider stream could not be decoded"
    );
    assert_eq!(
        ProviderError::OutputCap.to_string(),
        "provider output exceeded the stream ceiling"
    );
}

#[test]
fn provider_error_codes_are_the_single_source() {
    use rsia_protocol::ErrorCode;
    for (error, expected) in [
        (ProviderError::Aborted, None),
        (
            ProviderError::ProviderTimeout,
            Some(ErrorCode::ProviderTimeout),
        ),
        (
            ProviderError::ProviderUnavailable,
            Some(ErrorCode::ProviderUnavailable),
        ),
        (
            ProviderError::ProviderAuthError,
            Some(ErrorCode::ProviderAuth),
        ),
        (
            ProviderError::ProviderCapability,
            Some(ErrorCode::ProviderCapability),
        ),
        (
            ProviderError::ContextOverflow,
            Some(ErrorCode::ProviderContextOverflow),
        ),
        (
            ProviderError::StreamInterrupted,
            Some(ErrorCode::ProviderStreamInterrupted),
        ),
        (
            ProviderError::StreamError,
            Some(ErrorCode::ProviderStreamError),
        ),
        (
            ProviderError::DecodeError,
            Some(ErrorCode::ProviderDecodeError),
        ),
        (ProviderError::OutputCap, Some(ErrorCode::ProviderOutputCap)),
        (ProviderError::InternalError, Some(ErrorCode::InternalError)),
    ] {
        assert_eq!(error.error_code(), expected, "{error:?}");
    }
    assert_eq!(
        ProviderError::Classified {
            failure: ProviderFailure::Rejected,
            retry_after_ms: None,
        }
        .error_code(),
        Some(ErrorCode::InternalError)
    );
    assert_eq!(
        ProviderError::Classified {
            failure: ProviderFailure::QuotaExceeded,
            retry_after_ms: None,
        }
        .error_code(),
        Some(ErrorCode::ProviderQuotaExceeded)
    );
}

#[test]
fn sandbox_error_display() {
    assert_eq!(
        SandboxError::SandboxUnavailable.to_string(),
        "sandbox unavailable"
    );
    assert_eq!(SandboxError::SandboxTimeout.to_string(), "sandbox timeout");
    assert_eq!(SandboxError::Cancelled.to_string(), "sandbox cancelled");
    assert_eq!(
        SandboxError::InternalError.to_string(),
        "sandbox internal error"
    );
}

#[test]
fn context_error_display() {
    let id = ContributorId::new("memory").unwrap();
    assert_eq!(
        ContextError::ContributorUnavailable {
            id: id.clone(),
            message: "not ready".to_owned(),
        }
        .to_string(),
        "contributor `memory` unavailable: not ready"
    );
    assert_eq!(
        ContextError::InvalidRequest {
            message: "empty conversation".to_owned(),
        }
        .to_string(),
        "invalid context request: empty conversation"
    );
}

#[test]
fn registration_error_display() {
    assert_eq!(
        RegistrationError::Conflict {
            kind: RegistrationKind::Provider,
            id: "openai".to_owned(),
        }
        .to_string(),
        "conflict: provider `openai`"
    );
    assert_eq!(
        RegistrationError::Conflict {
            kind: RegistrationKind::ToolProvider,
            id: "fs".to_owned(),
        }
        .to_string(),
        "conflict: tool_provider `fs`"
    );
    assert_eq!(
        RegistrationError::InvalidSpec {
            message: "missing manifest".to_owned(),
        }
        .to_string(),
        "invalid registration spec: missing manifest"
    );
}

#[test]
fn dispose_error_display_and_fields() {
    let error = DisposeError {
        registration_id: 42,
        message: "cleanup failed".to_owned(),
    };
    assert_eq!(error.registration_id, 42);
    assert_eq!(error.message, "cleanup failed");
    assert_eq!(
        error.to_string(),
        "dispose failed for registration 42: cleanup failed"
    );
}

#[test]
fn sink_closed_display_and_inequality() {
    assert_eq!(SinkClosed::Cancelled.to_string(), "sink closed: cancelled");
    assert_eq!(SinkClosed::Closed.to_string(), "sink closed: closed");
    assert_ne!(SinkClosed::Cancelled, SinkClosed::Closed);
}

#[test]
fn sink_closed_is_copy() {
    let state = SinkClosed::Cancelled;
    let copy = state;
    assert_eq!(state, copy);
}

#[test]
fn all_errors_are_clone_eq_and_std_errors() {
    fn assert_traits<E: Error + Clone + PartialEq + Eq>() {}

    assert_traits::<ToolError>();
    assert_traits::<ProviderError>();
    assert_traits::<SandboxError>();
    assert_traits::<ContextError>();
    assert_traits::<RegistrationError>();
    assert_traits::<DisposeError>();
    assert_traits::<SinkClosed>();

    let error = ToolError::ToolNotFound;
    assert_eq!(error.clone(), error);
}
