//! The numeric constants owned by the envelope, derived from the catalog.

use crate::ErrorCode;

/// Malformed JSON.
pub const PARSE_ERROR: i32 = ErrorCode::ParseError.number();
/// The envelope violates JSON-RPC or a protocol rule.
pub const INVALID_REQUEST: i32 = ErrorCode::InvalidRequest.number();
/// The request's major version is not accepted.
pub const VERSION_MISMATCH: i32 = ErrorCode::VersionMismatch.number();
/// `params.protocol_version` is absent.
pub const PROTOCOL_VERSION_MISSING: i32 = ErrorCode::ProtocolVersionMissing.number();

/// Message for [`PARSE_ERROR`].
pub const MSG_PARSE_ERROR: &str = ErrorCode::ParseError.default_message();
/// Message for [`INVALID_REQUEST`] when the cause is not more specific.
pub const MSG_INVALID_REQUEST: &str = ErrorCode::InvalidRequest.default_message();
/// Message for [`VERSION_MISMATCH`].
pub const MSG_VERSION_MISMATCH: &str = ErrorCode::VersionMismatch.default_message();
/// Message for [`PROTOCOL_VERSION_MISSING`].
pub const MSG_PROTOCOL_VERSION_MISSING: &str = ErrorCode::ProtocolVersionMissing.default_message();
