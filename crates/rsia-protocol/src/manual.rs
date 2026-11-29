//! The error-code manual, generated from the catalog (spec 74 §3 rule 1).
//!
//! [`manual_markdown`] renders one entry per [`ErrorCode::ALL`] code from the
//! catalog's own fields plus the trigger and remedy prose below. The prose
//! lives beside the catalog it describes, in two exhaustive matches: adding a
//! code to `catalog.rs` without writing its manual entries is a compile
//! error, and the golden test keeps `docs/error-codes.md` current.

use crate::ErrorCode;

/// Render the error-code manual: one entry per catalog code, in catalog order.
#[must_use]
pub fn manual_markdown() -> String {
    let mut out = String::from(
        "# rsia error codes\n\n\
         Generated from `ErrorCode` (`crates/rsia-protocol/src/catalog.rs`). \
         Do not edit by hand.\n\
         Regenerate with: `cargo test -p rsia-protocol write_manual -- --ignored`\n",
    );
    for code in ErrorCode::ALL {
        out.push_str(&format!(
            "\n### {} `{}`\n\n\
             - class: {}, retryable: {}\n\
             - 含义: {}\n\
             - 触发条件: {}\n\
             - 处理建议: {}\n",
            code.number(),
            code.as_str(),
            code.class().as_str(),
            if code.retryable() { "yes" } else { "no" },
            code.default_message(),
            trigger(*code),
            remedy(*code),
        ));
    }
    out
}

/// When the sender emits this code.
///
/// Exhaustive over the catalog on purpose: a new `ErrorCode` variant does not
/// compile until its manual entry is written (spec 74 §3 rule 1).
fn trigger(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::ParseError => "the request body is not valid JSON",
        ErrorCode::InvalidRequest => "the envelope violates JSON-RPC or a protocol rule",
        ErrorCode::VersionMismatch => "the request's major protocol version is not accepted",
        ErrorCode::ProtocolVersionMissing => "`params.protocol_version` is absent",
        ErrorCode::Unauthorized => "the caller lacks the identity this method requires",
        ErrorCode::Forbidden => "the caller is authenticated but not allowed to call this method",
        ErrorCode::NotFound_ => "the referenced session, workspace, or resource does not exist",
        ErrorCode::Conflict_ => "two writers raced on the same mutable resource",
        ErrorCode::Validation_ => "a request field failed validation",
        ErrorCode::BudgetExceeded => "the turn or session exceeded its token or cost budget",
        ErrorCode::EstopActive => "the emergency stop is engaged",
        ErrorCode::ApprovalRequired => "the tool call needs an approval that has not been granted",
        ErrorCode::ApprovalDenied => "the user denied the approval request",
        ErrorCode::SandboxUnavailable => "the sandbox backend cannot run on this machine",
        ErrorCode::SandboxViolation => "the command tried to leave the sandbox boundary",
        ErrorCode::CommandBlocked => "the shell policy blocks this command",
        ErrorCode::FileNotRead => "the file was written or edited before being read",
        ErrorCode::StaleRead => "the read the write was based on is no longer the latest state",
        ErrorCode::WorkspaceBusy => "another turn holds the workspace lock",
        ErrorCode::PathEscaped => "the path resolves outside the workspace roots",
        ErrorCode::ToolTimeout => "the tool call exceeded its time budget",
        ErrorCode::ToolFailed => "the tool itself returned an error",
        ErrorCode::ReceiptInvalid => "a tool receipt failed verification",
        ErrorCode::ProviderTimeout => "the provider did not answer in time",
        ErrorCode::ProviderRateLimited => "the provider answered 429",
        ErrorCode::ProviderError => "the provider answered with a server error",
        ErrorCode::StorageFull => "the data root's volume has no space left",
        ErrorCode::BlobCorrupt => "a blob failed its integrity check",
        ErrorCode::EventLogGap => "the event log is missing a sequence number",
        ErrorCode::TornTail => "the log's tail was torn by a crash mid-write",
        ErrorCode::ConfigInvalid => "the configuration does not satisfy the schema",
        ErrorCode::ConfigApplyFailed => "the configuration failed to apply at runtime",
        ErrorCode::RestartRequired => "the applied change needs a daemon restart to take effect",
        ErrorCode::BindingImmutable => {
            "the session-to-workspace binding cannot change after creation"
        }
        ErrorCode::VersionConflict => "the edit targets a version that no longer exists",
        ErrorCode::TodoRejected => "the todo update violates the projection rules",
        ErrorCode::InternalError => "an unexpected failure inside rsia",
        ErrorCode::ResyncRequired => "the client's event cursor is behind the log's retention",
        ErrorCode::MethodNotFound => "the method name is not in the catalog",
        ErrorCode::InvalidParams => "the method params violate the method's schema",
        ErrorCode::NotImplemented => {
            "the method is cataloged but this daemon does not implement it"
        }
        ErrorCode::CursorInvalid => "the pagination cursor no longer matches the collection",
        ErrorCode::IndexRebuilding => "the SQLite index is being rebuilt and cannot answer yet",
        ErrorCode::ContextBudgetTooSmall => {
            "the configured context budget cannot fit the required slices"
        }
        ErrorCode::ProviderAuth => "the provider rejected the credential",
        ErrorCode::ProviderUnavailable => "the provider endpoint is unreachable",
        ErrorCode::ProviderCapability => "the model does not support the requested capability",
        ErrorCode::TooManyRequests => "the daemon is serving more concurrent requests than allowed",
        ErrorCode::CronInvalidRule => "the cron rule is not a valid schedule",
        ErrorCode::CronTimeout => "a cron run exceeded its time budget",
        ErrorCode::ProviderOutputIncomplete => {
            "provider output hit the limit and automatic continuation did not complete the answer"
        }
        ErrorCode::ProviderEmptyCompletion => {
            "the provider returned no visible answer after automatic continuation"
        }
        ErrorCode::ProviderStreamInterrupted => {
            "the provider stream ended without a terminal frame"
        }
        ErrorCode::ProviderStreamError => "the provider reported an error mid-stream",
        ErrorCode::ProviderDecodeError => "the provider stream could not be decoded",
        ErrorCode::ProviderOutputCap => "provider output exceeded the stream ceiling",
        ErrorCode::ProviderContextOverflow => "the request exceeded the provider's context window",
        ErrorCode::ProviderQuotaExceeded => "the provider account is out of quota",
    }
}

/// What the receiver should do about this code.
///
/// Exhaustive for the same reason as [`trigger`]: the entry cannot be
/// forgotten, only written.
fn remedy(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::ParseError => "fix the request body; no retry",
        ErrorCode::InvalidRequest => "fix the envelope shape; no retry",
        ErrorCode::VersionMismatch => {
            "restart or upgrade the daemon so both sides speak the same major \
             version; no retry"
        }
        ErrorCode::ProtocolVersionMissing => {
            "send `protocol_version` in the request params; no retry"
        }
        ErrorCode::Unauthorized => "authenticate correctly; no retry",
        ErrorCode::Forbidden => "use an identity with the required permission; no retry",
        ErrorCode::NotFound_ => {
            "check the identifier and list what exists before retrying; no retry"
        }
        ErrorCode::Conflict_ => "re-read the current state and retry with it",
        ErrorCode::Validation_ => "fix the field named in `data.details`; no retry",
        ErrorCode::BudgetExceeded => "raise the budget in config or start a new session; no retry",
        ErrorCode::EstopActive => "clear the emergency stop before retrying; no retry",
        ErrorCode::ApprovalRequired => {
            "approve the request in the approval prompt or pre-allow the action \
             in `rsia permissions`; no retry"
        }
        ErrorCode::ApprovalDenied => {
            "adjust the permission rules or ask again with a different action; \
             no retry"
        }
        ErrorCode::SandboxUnavailable => {
            "install the platform sandbox backend (`bubblewrap` on Linux) and \
             re-run `rsia doctor`; no retry"
        }
        ErrorCode::SandboxViolation => "keep the command inside the sandboxed roots; no retry",
        ErrorCode::CommandBlocked => {
            "run an allowed command or change the shell policy in config; no retry"
        }
        ErrorCode::FileNotRead => "read the file first, then edit it; no retry",
        ErrorCode::StaleRead => "re-read the file and retry the edit on the current content",
        ErrorCode::WorkspaceBusy => "wait for the running turn to finish, then retry",
        ErrorCode::PathEscaped => {
            "keep paths inside the registered workspace or add the directory \
             with `rsia workspace add`; no retry"
        }
        ErrorCode::ToolTimeout => {
            "retry with a longer tool timeout in config, or split the command"
        }
        ErrorCode::ToolFailed => "read the tool's error detail and fix the command; no retry",
        ErrorCode::ReceiptInvalid => {
            "the log may be tampered or corrupt; re-run `rsia doctor` and check \
             the storage volume; no retry"
        }
        ErrorCode::ProviderTimeout => "retry; if it repeats, check the provider's status",
        ErrorCode::ProviderRateLimited => "retry with backoff; check the provider's quota",
        ErrorCode::ProviderError => {
            "retry with backoff; if it repeats, check the provider's status"
        }
        ErrorCode::StorageFull => {
            "free space on the data root's volume (see `rsia doctor`), then retry"
        }
        ErrorCode::BlobCorrupt => {
            "restore from backup or remove the corrupt blob; retry after repair"
        }
        ErrorCode::EventLogGap => "run the daemon so it resyncs the log, then retry",
        ErrorCode::TornTail => "the daemon isolates the torn tail on restart; restart and retry",
        ErrorCode::ConfigInvalid => "run `rsia config validate` for the offending field; no retry",
        ErrorCode::ConfigApplyFailed => {
            "run `rsia config validate`, fix the field, then re-apply; no retry"
        }
        ErrorCode::RestartRequired => {
            "restart with `rsia daemon stop && rsia daemon start`; no retry"
        }
        ErrorCode::BindingImmutable => "create a new session with the wanted binding; no retry",
        ErrorCode::VersionConflict => "re-read the current version and retry the change on it",
        ErrorCode::TodoRejected => "fix the todo payload named in the error detail; no retry",
        ErrorCode::InternalError => {
            "check the daemon log at the path `rsia status` prints, and file a \
             bug if it repeats; no retry"
        }
        ErrorCode::ResyncRequired => {
            "re-attach the session from the earliest available event; no retry"
        }
        ErrorCode::MethodNotFound => {
            "check the method spelling against the protocol method catalog; a \
             CLI newer than the daemon also reports this - restart the daemon; \
             no retry"
        }
        ErrorCode::InvalidParams => "fix the params named in the error detail; no retry",
        ErrorCode::NotImplemented => {
            "usually a CLI newer than the daemon: restart or upgrade the \
             daemon; no retry"
        }
        ErrorCode::CursorInvalid => "restart pagination from the first page; no retry",
        ErrorCode::IndexRebuilding => "wait for the rebuild to finish, then retry",
        ErrorCode::ContextBudgetTooSmall => {
            "raise the context budget in config; `rsia config validate` shows \
             the schema; no retry"
        }
        ErrorCode::ProviderAuth => "re-run `rsia provider login` for that provider; no retry",
        ErrorCode::ProviderUnavailable => {
            "retry; if it repeats, check the network and the provider's status"
        }
        ErrorCode::ProviderCapability => {
            "drop the capability from the request or pick a model that supports \
             it; no retry"
        }
        ErrorCode::TooManyRequests => "retry after the in-flight requests finish",
        ErrorCode::CronInvalidRule => "fix the rule with `rsia cron edit`; no retry",
        ErrorCode::CronTimeout => "retry the job, or raise its timeout in the cron rule",
        ErrorCode::ProviderOutputIncomplete => {
            "retry, or reduce the ask so the answer fits one stream"
        }
        ErrorCode::ProviderEmptyCompletion => {
            "retry; if it repeats, shorten the prompt or switch the model"
        }
        ErrorCode::ProviderStreamInterrupted => {
            "retry; the turn resumes from the last delivered event"
        }
        ErrorCode::ProviderStreamError => {
            "retry with backoff; if it repeats, check the provider's status"
        }
        ErrorCode::ProviderDecodeError => {
            "retry; if it repeats, check the provider's API version and model name"
        }
        ErrorCode::ProviderOutputCap => "split the ask or raise the output cap in config",
        ErrorCode::ProviderContextOverflow => {
            "compact the session or shorten the prompt, then retry"
        }
        ErrorCode::ProviderQuotaExceeded => {
            "check the provider's billing or quota page; retry after quota resets"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::Path;

    /// The committed manual, relative to this crate.
    const MANUAL_PATH: &str = "../../docs/error-codes.md";

    #[test]
    fn manual_entry_count_equals_the_catalog() {
        assert_eq!(
            manual_markdown().matches("\n### ").count(),
            ErrorCode::ALL.len()
        );
    }

    #[test]
    fn committed_manual_is_current() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(MANUAL_PATH);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), manual_markdown());
    }

    #[test]
    #[ignore = "writes docs/error-codes.md; run explicitly to regenerate"]
    fn write_manual() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(MANUAL_PATH);
        std::fs::write(&path, manual_markdown()).unwrap();
    }
}
