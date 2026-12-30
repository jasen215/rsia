//! The frozen error code catalog.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ErrorClass;

macro_rules! error_codes {
    ($(($variant:ident, $wire:literal, $number:literal, $class:ident, $message:literal)),+ $(,)?) => {
        /// A frozen error code: one integer, one wire name, one class.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum ErrorCode {
            $($variant),+
        }

        impl ErrorCode {
            /// Every code, in spec order.
            pub const ALL: &'static [ErrorCode] = &[$(ErrorCode::$variant),+];

            /// The frozen integer sent as `error.code`.
            pub const fn number(self) -> i32 {
                match self { $(Self::$variant => $number),+ }
            }

            /// The frozen string sent as `data.code`.
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $wire),+ }
            }

            /// The message used when a caller has nothing more specific.
            pub const fn default_message(self) -> &'static str {
                match self { $(Self::$variant => $message),+ }
            }

            /// The class this code belongs to.
            pub const fn class(self) -> ErrorClass {
                match self { $(Self::$variant => ErrorClass::$class),+ }
            }
        }
    };
}

error_codes! {
    (ParseError, "parse_error", -32700, Protocol, "parse error"),
    (InvalidRequest, "invalid_request", -32600, Protocol, "invalid request"),
    (VersionMismatch, "version_mismatch", -32001, Protocol, "protocol version mismatch"),
    (ProtocolVersionMissing, "protocol_version_missing", -32002, Protocol, "protocol_version is required"),
    (Unauthorized, "unauthorized", 1001, Auth, "unauthorized"),
    (Forbidden, "forbidden", 1002, Auth, "forbidden"),
    (NotFound_, "not_found", 1003, NotFound, "not found"),
    (Conflict_, "conflict", 1004, Conflict, "conflict"),
    (Validation_, "validation", 1005, Validation, "validation failed"),
    (BudgetExceeded, "budget_exceeded", 1006, BudgetExceeded, "budget exceeded"),
    (EstopActive, "estop_active", 1007, Security, "emergency stop is active"),
    (ApprovalRequired, "approval_required", 1008, Security, "approval required"),
    (ApprovalDenied, "approval_denied", 1009, Security, "approval denied"),
    (SandboxUnavailable, "sandbox_unavailable", 1010, Sandbox, "sandbox unavailable"),
    (SandboxViolation, "sandbox_violation", 1011, Sandbox, "sandbox violation"),
    (CommandBlocked, "command_blocked", 1012, Security, "command blocked by policy"),
    (FileNotRead, "file_not_read", 1013, Validation, "file must be read before it is written"),
    (StaleRead, "stale_read", 1014, Conflict, "stale read"),
    (WorkspaceBusy, "workspace_busy", 1015, Conflict, "workspace is busy"),
    (PathEscaped, "path_escaped", 1016, Security, "path escapes the workspace"),
    (ToolTimeout, "tool_timeout", 1017, Timeout, "tool timed out"),
    (ToolFailed, "tool_failed", 1018, Internal, "tool failed"),
    (ReceiptInvalid, "receipt_invalid", 1019, Security, "receipt invalid"),
    (ProviderTimeout, "provider_timeout", 1020, Timeout, "provider timed out"),
    (ProviderRateLimited, "provider_rate_limited", 1021, Provider, "provider rate limited"),
    (ProviderError, "provider_error", 1022, Provider, "provider error"),
    (StorageFull, "storage_full", 1023, Storage, "storage full"),
    (BlobCorrupt, "blob_corrupt", 1024, Storage, "blob is corrupt"),
    (EventLogGap, "event_log_gap", 1025, Storage, "event log gap"),
    (TornTail, "torn_tail", 1026, Storage, "torn tail"),
    (ConfigInvalid, "config_invalid", 1027, Config, "invalid configuration"),
    (ConfigApplyFailed, "config_apply_failed", 1028, Config, "config apply failed"),
    (RestartRequired, "restart_required", 1029, Config, "restart required"),
    (BindingImmutable, "binding_immutable", 1030, Config, "binding is immutable"),
    (VersionConflict, "version_conflict", 1031, Conflict, "version conflict"),
    (TodoRejected, "todo_rejected", 1032, Validation, "todo rejected"),
    (InternalError, "internal_error", 1033, Internal, "internal error"),
    (ResyncRequired, "resync_required", 1034, Protocol, "resync required"),
    (MethodNotFound, "method_not_found", -32601, Protocol, "method not found"),
    (InvalidParams, "invalid_params", -32602, Protocol, "invalid params"),
    (NotImplemented, "not_implemented", 1035, Protocol, "method not implemented"),
    (CursorInvalid, "cursor_invalid", 1036, Protocol, "cursor invalid"),
    (IndexRebuilding, "index_rebuilding", 1037, Conflict, "index rebuilding"),
    (ContextBudgetTooSmall, "context_budget_too_small", 1038, Config, "context budget too small"),
    (ProviderAuth, "provider_auth", 1039, Auth, "provider authentication failed"),
    (ProviderUnavailable, "provider_unavailable", 1040, Provider, "provider unavailable"),
    (ProviderCapability, "provider_capability", 1041, Config, "provider capability unsupported"),
    (TooManyRequests, "too_many_requests", 1042, Conflict, "too many requests"),
    (CronInvalidRule, "cron_invalid_rule", 1043, Validation, "cron rule is invalid"),
    (CronTimeout, "cron_timeout", 1044, Timeout, "cron run timed out"),
    (
        ProviderOutputIncomplete,
        "provider_output_incomplete",
        1045,
        Provider,
        "provider output hit the limit and automatic continuation did not complete the answer"
    ),
    (
        ProviderEmptyCompletion,
        "provider_empty_completion",
        1046,
        Provider,
        "provider returned no visible answer after automatic continuation"
    ),
    (
        ProviderStreamInterrupted,
        "provider_stream_interrupted",
        1047,
        Provider,
        "provider stream ended without a terminal frame"
    ),
    (
        ProviderStreamError,
        "provider_stream_error",
        1048,
        Provider,
        "provider reported an error mid-stream"
    ),
    (
        ProviderDecodeError,
        "provider_decode_error",
        1049,
        Provider,
        "provider stream could not be decoded"
    ),
    (
        ProviderOutputCap,
        "provider_output_cap",
        1050,
        Provider,
        "provider output exceeded the stream ceiling"
    ),
    (
        ProviderContextOverflow,
        "provider_context_overflow",
        1051,
        Provider,
        "provider context overflow"
    ),
    (
        ProviderQuotaExceeded,
        "provider_quota_exceeded",
        1052,
        Provider,
        "provider quota exceeded"
    ),
    (
        SessionLimit,
        "session_limit",
        1053,
        Conflict,
        "process session limit reached"
    ),
    (
        PtyUnavailable,
        "pty_unavailable",
        1054,
        Sandbox,
        "pty is unavailable"
    ),
    (
        KillUnconfirmed,
        "kill_unconfirmed",
        1055,
        Conflict,
        "process group termination was not confirmed"
    ),
    (
        SessionPostureNarrowed,
        "session_posture_narrowed",
        1056,
        Sandbox,
        "process session boundary is wider than the current policy allows"
    ),
    (
        WriteUnavailable,
        "write_unavailable",
        1057,
        Validation,
        "process session has no stdin"
    ),
    (
        StaleSession,
        "stale_session",
        1058,
        NotFound,
        "process session is from a previous daemon run"
    ),
    (
        StickyShellUncertain,
        "sticky_shell_uncertain",
        1059,
        Conflict,
        "sticky shell state is uncertain after an incomplete command"
    ),
}

impl ErrorCode {
    /// Whether this code may be retried, which its class alone decides.
    pub fn retryable(self) -> bool {
        self.class().retryable()
    }

    /// The catalog code for an integer, or `None` when it is not in the catalog.
    pub fn from_number(number: i32) -> Option<ErrorCode> {
        ErrorCode::ALL
            .iter()
            .copied()
            .find(|code| code.number() == number)
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for ErrorCode {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        ErrorCode::ALL
            .iter()
            .copied()
            .find(|code| code.as_str() == text)
            .ok_or_else(|| format!("unknown error code: {text}"))
    }
}

impl Serialize for ErrorCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ErrorCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::ErrorCode;
    use crate::ErrorClass;

    #[test]
    fn numbers_are_unique_and_in_range() {
        let mut numbers: Vec<i32> = ErrorCode::ALL.iter().map(|code| code.number()).collect();
        let total = numbers.len();
        numbers.sort_unstable();
        numbers.dedup();
        assert_eq!(numbers.len(), total, "integer codes must be unique");
        assert_eq!(total, 65);
        for code in ErrorCode::ALL {
            let number = code.number();
            let protocol = matches!(number, -32700 | -32600 | -32601 | -32602 | -32001 | -32002);
            assert!(
                protocol || (1001..=1059).contains(&number),
                "{code} has {number}"
            );
        }
    }

    #[test]
    fn provider_stream_failure_codes_are_appended_after_1046() {
        for (code, number, wire, message) in [
            (
                ErrorCode::ProviderStreamInterrupted,
                1047,
                "provider_stream_interrupted",
                "provider stream ended without a terminal frame",
            ),
            (
                ErrorCode::ProviderStreamError,
                1048,
                "provider_stream_error",
                "provider reported an error mid-stream",
            ),
            (
                ErrorCode::ProviderDecodeError,
                1049,
                "provider_decode_error",
                "provider stream could not be decoded",
            ),
            (
                ErrorCode::ProviderOutputCap,
                1050,
                "provider_output_cap",
                "provider output exceeded the stream ceiling",
            ),
        ] {
            assert_eq!(code.number(), number);
            assert_eq!(code.as_str(), wire);
            assert_eq!(code.default_message(), message);
            assert_eq!(code.class(), ErrorClass::Provider);
            assert!(code.retryable());
        }
    }

    #[test]
    fn appended_codes_keep_their_integers_and_classes() {
        assert_eq!(ErrorCode::MethodNotFound.number(), -32601);
        assert_eq!(ErrorCode::InvalidParams.number(), -32602);
        assert_eq!(ErrorCode::NotImplemented.number(), 1035);
        assert_eq!(ErrorCode::CursorInvalid.number(), 1036);
        assert_eq!(ErrorCode::IndexRebuilding.number(), 1037);
        assert_eq!(ErrorCode::IndexRebuilding.class(), ErrorClass::Conflict);
        assert!(ErrorCode::IndexRebuilding.retryable());
        assert!(!ErrorCode::CursorInvalid.retryable());
    }

    #[test]
    fn wire_names_round_trip() {
        for code in ErrorCode::ALL {
            let json = serde_json::to_string(code).unwrap();
            assert_eq!(json, format!("\"{}\"", code.as_str()));
            assert_eq!(json.trim_matches('"').parse::<ErrorCode>().unwrap(), *code);
        }
    }

    #[test]
    fn from_number_rejects_unknown_and_round_trips_known() {
        assert_eq!(ErrorCode::from_number(9999), None);
        for code in ErrorCode::ALL {
            assert_eq!(ErrorCode::from_number(code.number()), Some(*code));
        }
    }

    #[test]
    fn retryable_follows_the_class_table() {
        for code in ErrorCode::ALL {
            let expected = matches!(
                code.class(),
                ErrorClass::Conflict
                    | ErrorClass::Timeout
                    | ErrorClass::Provider
                    | ErrorClass::Storage
            );
            assert_eq!(code.retryable(), expected, "{code}");
        }
    }

    #[test]
    fn underscore_variants_keep_clean_wire_names() {
        assert_eq!(ErrorCode::NotFound_.as_str(), "not_found");
        assert_eq!(ErrorCode::Conflict_.as_str(), "conflict");
        assert_eq!(ErrorCode::Validation_.as_str(), "validation");
        assert_eq!(ErrorCode::NotFound_.to_string(), "not_found");
    }
}
