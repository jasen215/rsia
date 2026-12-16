#![allow(dead_code, unused_imports)]
//! p38.0 §3.3 rule 4: the fixed provider-error to catalog-code mapping.

use rsia_extension::{ProviderError, ProviderFailure};
use rsia_protocol::ErrorCode;
use rsia_provider::mapping::error_code_for;

#[test]
fn every_provider_error_maps_to_the_loop_table() {
    let cases = [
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
        (ProviderError::InternalError, Some(ErrorCode::InternalError)),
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
        (
            ProviderError::Classified {
                failure: ProviderFailure::Auth,
                retry_after_ms: None,
            },
            Some(ErrorCode::ProviderAuth),
        ),
        (
            ProviderError::Classified {
                failure: ProviderFailure::RateLimited,
                retry_after_ms: Some(1_000),
            },
            Some(ErrorCode::ProviderUnavailable),
        ),
        (
            ProviderError::Classified {
                failure: ProviderFailure::QuotaExceeded,
                retry_after_ms: None,
            },
            Some(ErrorCode::ProviderQuotaExceeded),
        ),
        (
            ProviderError::Classified {
                failure: ProviderFailure::Rejected,
                retry_after_ms: None,
            },
            Some(ErrorCode::InternalError),
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(error_code_for(&error), expected, "{error:?}");
        assert_eq!(error_code_for(&error), error.error_code(), "{error:?}");
    }
}
