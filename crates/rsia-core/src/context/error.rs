//! Build-time context errors (spec 34 §5).
//!
//! These are the only failures that reject a build. Contributor panics and
//! `Err` results, and same-kind deduplication, are diagnostics recorded in
//! `ContextDiagnostics`, never build failures.

use rsia_extension::SegmentKind;
use thiserror::Error;

/// Why assembling the turn context failed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ContextBuildError {
    /// No contributor produced a `BasePrompt`; the prompt must not be sent empty.
    #[error("the base prompt is missing from the assembled context")]
    MissingBasePrompt,
    /// A subagent turn produced no `SubagentProtocol` segment; the prompt must
    /// never be sent without the subagent rules.
    #[error("the subagent protocol is missing from the assembled context")]
    MissingSubagentProtocol,
    /// A segment was placed in a channel its kind does not own.
    #[error("segment kind `{kind}` was placed in a channel it does not own")]
    SegmentChannelMismatch { kind: SegmentKind },
    /// A `History` or `ToolResults` segment carried non-empty content.
    #[error("history segment kind `{kind}` must have empty content")]
    HistorySegmentNotText { kind: SegmentKind },
}
