#![allow(dead_code, unused_imports)]
use rsia_protocol::{ErrorClass, ErrorCode, ErrorObject, Response};
use serde_json::Value;

const CATALOG: &str = include_str!("../contract/errors/catalog.jsonl");
const UNKNOWN: &str = include_str!("../contract/errors/unknown_code.json");
const MISSING_DATA: &str = include_str!("../contract/errors/missing_data.json");

fn one_line(input: &str) -> &str {
    input.trim_end_matches('\n')
}

fn catalog_lines() -> Vec<&'static str> {
    CATALOG
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect()
}

#[test]
fn ac4_catalog_has_exactly_one_line_per_code_in_order() {
    let lines = catalog_lines();
    assert_eq!(lines.len(), ErrorCode::ALL.len());
    for (line, code) in lines.into_iter().zip(ErrorCode::ALL) {
        let object: ErrorObject = serde_json::from_str(line).unwrap();
        assert_eq!(object.code_enum(), *code, "{line}");
        assert_eq!(object.code, code.number(), "{line}");
    }
}

#[test]
fn ac4_catalog_lines_are_byte_stable() {
    for (line, code) in catalog_lines().into_iter().zip(ErrorCode::ALL) {
        let object: ErrorObject = serde_json::from_str(line).unwrap();
        assert_eq!(serde_json::to_string(&object).unwrap(), line, "{code}");
    }
}

#[test]
fn ac2_golden_data_matches_the_code_table() {
    for (line, code) in catalog_lines().into_iter().zip(ErrorCode::ALL) {
        let value: Value = serde_json::from_str(line).unwrap();
        let data = &value["data"];
        assert_eq!(
            data["class"],
            serde_json::to_value(code.class()).unwrap(),
            "{code}"
        );
        assert_eq!(data["code"], Value::String(code.as_str().into()), "{code}");
        assert_eq!(
            data["message"],
            Value::String(code.default_message().into()),
            "{code}"
        );
        assert_eq!(data["retryable"], Value::Bool(code.retryable()), "{code}");
        let mut keys: Vec<&str> = data
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["class", "code", "message", "retryable"], "{code}");
    }
}

#[test]
fn the_continuation_codes_are_appended_in_order() {
    assert_eq!(ErrorCode::ProviderOutputIncomplete.number(), 1045);
    assert_eq!(
        ErrorCode::ProviderOutputIncomplete.as_str(),
        "provider_output_incomplete"
    );
    assert_eq!(
        ErrorCode::ProviderOutputIncomplete.class(),
        ErrorClass::Provider
    );
    assert!(ErrorCode::ProviderOutputIncomplete.retryable());
    assert_eq!(ErrorCode::ProviderEmptyCompletion.number(), 1046);
    assert_eq!(
        ErrorCode::ProviderEmptyCompletion.as_str(),
        "provider_empty_completion"
    );
    assert_eq!(
        ErrorCode::ProviderEmptyCompletion.class(),
        ErrorClass::Provider
    );
    assert!(ErrorCode::ProviderEmptyCompletion.retryable());
    assert_eq!(ErrorCode::ProviderContextOverflow.number(), 1051);
    assert_eq!(
        ErrorCode::ProviderContextOverflow.as_str(),
        "provider_context_overflow"
    );
    assert_eq!(
        ErrorCode::ProviderContextOverflow.class(),
        ErrorClass::Provider
    );
    assert!(ErrorCode::ProviderContextOverflow.retryable());
    assert_eq!(ErrorCode::ProviderQuotaExceeded.number(), 1052);
    assert_eq!(
        ErrorCode::ProviderQuotaExceeded.as_str(),
        "provider_quota_exceeded"
    );
    assert_eq!(
        ErrorCode::ProviderQuotaExceeded.class(),
        ErrorClass::Provider
    );
    assert!(ErrorCode::ProviderQuotaExceeded.retryable());
    assert_eq!(ErrorCode::SessionLimit.number(), 1053);
    assert_eq!(ErrorCode::SessionLimit.as_str(), "session_limit");
    assert_eq!(ErrorCode::SessionLimit.class(), ErrorClass::Conflict);
    assert!(ErrorCode::SessionLimit.retryable());
    assert_eq!(ErrorCode::PtyUnavailable.number(), 1054);
    assert_eq!(ErrorCode::PtyUnavailable.as_str(), "pty_unavailable");
    assert_eq!(ErrorCode::PtyUnavailable.class(), ErrorClass::Sandbox);
    assert!(!ErrorCode::PtyUnavailable.retryable());
    assert_eq!(ErrorCode::KillUnconfirmed.number(), 1055);
    assert_eq!(ErrorCode::KillUnconfirmed.as_str(), "kill_unconfirmed");
    assert_eq!(ErrorCode::KillUnconfirmed.class(), ErrorClass::Conflict);
    assert!(ErrorCode::KillUnconfirmed.retryable());
    assert_eq!(ErrorCode::SessionPostureNarrowed.number(), 1056);
    assert_eq!(
        ErrorCode::SessionPostureNarrowed.as_str(),
        "session_posture_narrowed"
    );
    assert_eq!(
        ErrorCode::SessionPostureNarrowed.class(),
        ErrorClass::Sandbox
    );
    assert!(!ErrorCode::SessionPostureNarrowed.retryable());
    assert_eq!(ErrorCode::WriteUnavailable.number(), 1057);
    assert_eq!(ErrorCode::WriteUnavailable.as_str(), "write_unavailable");
    assert_eq!(ErrorCode::WriteUnavailable.class(), ErrorClass::Validation);
    assert!(!ErrorCode::WriteUnavailable.retryable());
    assert_eq!(ErrorCode::StaleSession.number(), 1058);
    assert_eq!(ErrorCode::StaleSession.as_str(), "stale_session");
    assert_eq!(ErrorCode::StaleSession.class(), ErrorClass::NotFound);
    assert!(!ErrorCode::StaleSession.retryable());
    assert_eq!(ErrorCode::StickyShellUncertain.number(), 1059);
    assert_eq!(
        ErrorCode::StickyShellUncertain.as_str(),
        "sticky_shell_uncertain"
    );
    assert_eq!(
        ErrorCode::StickyShellUncertain.class(),
        ErrorClass::Conflict
    );
    assert!(ErrorCode::StickyShellUncertain.retryable());
    assert_eq!(ErrorCode::ALL.len(), 65);
}

#[test]
fn ac3_retryable_codes_are_an_exact_list() {
    let retryable: Vec<&str> = ErrorCode::ALL
        .iter()
        .filter(|code| code.retryable())
        .map(|code| code.as_str())
        .collect();
    assert_eq!(
        retryable,
        [
            "conflict",
            "stale_read",
            "workspace_busy",
            "tool_timeout",
            "provider_timeout",
            "provider_rate_limited",
            "provider_error",
            "storage_full",
            "blob_corrupt",
            "event_log_gap",
            "torn_tail",
            "version_conflict",
            "index_rebuilding",
            "provider_unavailable",
            "too_many_requests",
            "cron_timeout",
            "provider_output_incomplete",
            "provider_empty_completion",
            "provider_stream_interrupted",
            "provider_stream_error",
            "provider_decode_error",
            "provider_output_cap",
            "provider_context_overflow",
            "provider_quota_exceeded",
            "session_limit",
            "kill_unconfirmed",
            "sticky_shell_uncertain",
        ]
    );
}

#[test]
fn ac5_unknown_code_degrades() {
    let response = Response::parse(one_line(UNKNOWN)).unwrap();
    let error = response.error.unwrap();
    assert_eq!(error.code, 9999);
    assert_eq!(error.code_enum(), ErrorCode::InternalError);
    assert_eq!(error.class(), ErrorClass::Internal);
    assert!(!error.retryable());
}

#[test]
fn missing_data_defaults_to_not_retryable() {
    let error = Response::parse(one_line(MISSING_DATA))
        .unwrap()
        .error
        .unwrap();
    assert_eq!(error.code_enum(), ErrorCode::ToolTimeout);
    assert_eq!(error.class(), ErrorClass::Timeout);
    assert!(!error.retryable());
}

#[test]
fn appended_codes_keep_the_catalog_tail_in_order() {
    // The table carried 43 lines (37 application codes plus 6 reserved
    // JSON-RPC codes) when p38 appended four codes at indices 43..47. The
    // channel feature appended `too_many_requests` at 47, p130 appended
    // `cron_invalid_rule` and `cron_timeout` at 48 and 49, and p38.1 appended
    // `provider_output_incomplete` and `provider_empty_completion` at 50 and
    // 51, and p32.3 appended the four stream-failure codes at indices 52..55.
    // p170 appended `provider_context_overflow` at index 56 (code 1051), and
    // p171 appended `provider_quota_exceeded` at index 57 (code 1052), and
    // 52.1 appended `session_limit`, `pty_unavailable`, and `kill_unconfirmed`
    // at indices 58..60 (codes 1053 to 1055), and 52.14 appended
    // `session_posture_narrowed` at index 61 (code 1056), and 52.10 appended
    // `write_unavailable` and `stale_session` at indices 62 and 63 (codes 1057
    // and 1058), and 52.6 appended `sticky_shell_uncertain` at index 64 (code
    // 1059), for 65 in total.
    // The indices are checked here so the frozen table cannot drift silently.
    assert_eq!(ErrorCode::ALL.len(), 65);
    let expected = [
        (
            ErrorCode::ContextBudgetTooSmall,
            1038,
            "context_budget_too_small",
            ErrorClass::Config,
            false,
        ),
        (
            ErrorCode::ProviderAuth,
            1039,
            "provider_auth",
            ErrorClass::Auth,
            false,
        ),
        (
            ErrorCode::ProviderUnavailable,
            1040,
            "provider_unavailable",
            ErrorClass::Provider,
            true,
        ),
        (
            ErrorCode::ProviderCapability,
            1041,
            "provider_capability",
            ErrorClass::Config,
            false,
        ),
    ];
    let tail = &ErrorCode::ALL[43..];
    for (code, (expected_code, number, wire, class, retryable)) in tail.iter().zip(expected) {
        assert_eq!(*code, expected_code);
        assert_eq!(code.number(), number);
        assert_eq!(code.as_str(), wire);
        assert_eq!(code.class(), class);
        assert_eq!(code.retryable(), retryable);
    }
    assert_eq!(ErrorCode::ALL[42], ErrorCode::IndexRebuilding);
    assert_eq!(ErrorCode::ALL[47], ErrorCode::TooManyRequests);
    assert_eq!(ErrorCode::ALL[48], ErrorCode::CronInvalidRule);
    assert_eq!(ErrorCode::ALL[49], ErrorCode::CronTimeout);
    assert_eq!(ErrorCode::ALL[50], ErrorCode::ProviderOutputIncomplete);
    assert_eq!(ErrorCode::ALL[51], ErrorCode::ProviderEmptyCompletion);
    assert_eq!(ErrorCode::ALL[52], ErrorCode::ProviderStreamInterrupted);
    assert_eq!(ErrorCode::ALL[53], ErrorCode::ProviderStreamError);
    assert_eq!(ErrorCode::ALL[54], ErrorCode::ProviderDecodeError);
    assert_eq!(ErrorCode::ALL[55], ErrorCode::ProviderOutputCap);
    assert_eq!(ErrorCode::ALL[56], ErrorCode::ProviderContextOverflow);
    assert_eq!(ErrorCode::ALL[57], ErrorCode::ProviderQuotaExceeded);
    assert_eq!(ErrorCode::ALL[58], ErrorCode::SessionLimit);
    assert_eq!(ErrorCode::ALL[59], ErrorCode::PtyUnavailable);
    assert_eq!(ErrorCode::ALL[60], ErrorCode::KillUnconfirmed);
    assert_eq!(ErrorCode::ALL[61], ErrorCode::SessionPostureNarrowed);
    assert_eq!(ErrorCode::ALL[62], ErrorCode::WriteUnavailable);
    assert_eq!(ErrorCode::ALL[63], ErrorCode::StaleSession);
    assert_eq!(ErrorCode::ALL[64], ErrorCode::StickyShellUncertain);
}
