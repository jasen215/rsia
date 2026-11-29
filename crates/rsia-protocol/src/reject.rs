//! The rejection every parse and negotiation path returns.

use crate::envelope::{ErrorObject, Response};
use crate::{ErrorCode, RequestId, VersionRange};

/// A refused frame: the error to send back plus whatever id could be recovered.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("{error}")]
pub struct ProtocolRejection {
    /// The id to answer with, when one could be read from the input.
    pub id: Option<RequestId>,
    /// The error object placed in the response.
    pub error: ErrorObject,
}

impl ProtocolRejection {
    /// Malformed JSON.
    pub fn parse_error(id: Option<RequestId>) -> Self {
        Self {
            id,
            error: ErrorObject::from_code(
                ErrorCode::ParseError,
                ErrorCode::ParseError.default_message(),
            ),
        }
    }

    /// A structurally invalid frame.
    pub fn invalid_request(id: Option<RequestId>, message: impl Into<String>) -> Self {
        Self {
            id,
            error: ErrorObject::from_code(ErrorCode::InvalidRequest, message),
        }
    }

    /// `params.protocol_version` is absent.
    pub fn protocol_version_missing(id: Option<RequestId>) -> Self {
        Self {
            id,
            error: ErrorObject::from_code(
                ErrorCode::ProtocolVersionMissing,
                ErrorCode::ProtocolVersionMissing.default_message(),
            ),
        }
    }

    /// The major version is not in `supported`.
    pub fn version_mismatch(id: Option<RequestId>, supported: VersionRange) -> Self {
        let data = serde_json::json!({ "supported": supported });
        Self {
            id,
            error: ErrorObject::from_code(
                ErrorCode::VersionMismatch,
                ErrorCode::VersionMismatch.default_message(),
            )
            .with_details(data),
        }
    }

    /// The numeric code carried by this rejection.
    pub fn code(&self) -> i32 {
        self.error.code
    }

    /// Turn the rejection into the response to send back.
    pub fn into_response(self) -> Response {
        Response::error(self.id, self.error)
    }
}
