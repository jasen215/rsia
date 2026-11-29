//! The tool output contract: bounded capture, budgeting, and redaction metadata.
//!
//! These types describe what happened to a tool's output on the way to the
//! model: how much the producer captured, how much survived the byte and line
//! budgets, which redaction rules fired, and whether the bytes were converted.
//! They are plain data. The processing itself belongs to `rsia-core`, which
//! consumes this contract and returns a [`ProcessedOutput`].
//!
//! `ToolOutputMeta` travels on [`crate::ToolResult::output_meta`] so the budget
//! consumer and the audit record read one structured account instead of
//! re-parsing the omission marker out of the text.

use serde::{Deserialize, Serialize};

/// Which part of the raw output the producer captured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CaptureEdge {
    /// The captured window is the complete output.
    Whole,
    /// The captured window is a contiguous prefix of the output.
    Head,
    /// The captured window is a contiguous suffix of the output.
    Tail,
}

/// What the capture digest covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DigestScope {
    /// The digest covers the captured stream declared by `bytes_seen`.
    CapturedStream,
    /// The digest covers the whole underlying file.
    ///
    /// `fs.read` uses this value for a line-range read, where `bytes_seen` is
    /// only the selected window.
    WholeFile,
}

/// The requested line window of a line-range read.
///
/// The lines actually shown are `start_line..=start_line + lines_kept - 1`;
/// `end_line` is the clamped end of the *request*, not the last shown line.
/// Only populated for a line-range read; a whole-file read leaves it `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionFacts {
    /// 1-based first requested line, inclusive.
    pub start_line: u32,
    /// 1-based last requested line, inclusive, after clamping to the file.
    pub end_line: u32,
    /// Total number of lines in the file.
    pub total_lines: u32,
    /// Total number of bytes in the file.
    pub file_bytes: u64,
}

/// What the producer observed while capturing output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureFacts {
    /// Bytes the producer actually observed. A lower bound when
    /// `capture_truncated` is set.
    pub bytes_seen: usize,
    /// Whether `bytes_seen` is exact. `false` when the producer stopped reading
    /// at the capture ceiling.
    pub bytes_seen_exact: bool,
    /// Whether content beyond `max_capture_bytes` was discarded.
    pub capture_truncated: bool,
    /// Whether `raw` is the whole output, a head window, or a tail window.
    pub edge: CaptureEdge,
    /// SHA-256 of the whole stream or the captured window, lowercase hex.
    pub digest: String,
    /// Whether the digest was computed over the captured window only.
    pub digest_partial: bool,
    /// Whether `digest` covers the captured stream or the whole file.
    pub digest_scope: DigestScope,
    /// Line-range position; `None` for a whole-file read.
    pub selection: Option<SelectionFacts>,
}

/// Which part of the output to keep when it exceeds the body budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Retention {
    /// Keep the beginning of the output.
    Head,
    /// Keep the end of the output.
    Tail,
    /// Keep both ends, splitting the budget by `head_ratio_bp` basis points.
    HeadTail {
        /// Share of the body budget given to the head, in basis points.
        head_ratio_bp: u16,
    },
}

/// Line-read facts carried alongside the byte limits (spec 141 §3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinePaging {
    /// Total number of lines in the file.
    pub total_lines: u32,
}

/// The byte and line ceilings applied to one tool's output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputLimits {
    /// Body budget in bytes, excluding the omission marker. `0` is valid.
    pub max_bytes: usize,
    /// Capture ceiling in bytes; must be at least `max_bytes`.
    pub max_capture_bytes: usize,
    /// Optional line ceiling. `None` means bytes only; built-in tools use
    /// `Some(DEFAULT_MAX_LINES)`.
    pub max_lines: Option<usize>,
    /// Which part of an over-budget output to keep.
    pub retention: Retention,
    /// Line-read facts; `None` keeps spec 46's byte-only semantics.
    #[serde(default)]
    pub lines: Option<LinePaging>,
}

/// How matched secrets are replaced in the output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RedactionMode {
    /// Replace the secret with a fixed mask.
    Mask,
    /// Replace the secret with `[[redacted:{rule_id}]]`, which cannot be
    /// replayed as a credential.
    Sentinel,
    /// Do not apply any redaction rule; no hits are reported.
    Off,
}

/// Which kind of output feed the policy applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourceKind {
    /// Terminal command output.
    Terminal,
    /// A regular file read.
    FileRead,
    /// A file read whose declared purpose is secrets.
    SecretFile,
    /// Structured output such as JSON or XML.
    Structured,
}

/// The redaction ruleset and its runtime settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionPolicy {
    /// Ruleset identifier, for example `rsia.redact.v2`.
    pub ruleset: String,
    /// Ruleset version; enters the digest and the receipt.
    pub version: String,
    /// How matches are replaced.
    pub mode: RedactionMode,
    /// Which kind of output feed this policy applies to.
    pub source: SourceKind,
    /// Rule identifiers that must not be applied.
    pub allowlist: Vec<String>,
}

/// The family a redaction rule belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RedactionKind {
    /// A well-known token prefix such as `sk-`.
    Prefix,
    /// A credential carried in an HTTP header.
    Header,
    /// A secret assigned to a name such as `PASSWORD=`.
    Assignment,
    /// A PEM private key block.
    PrivateKey,
    /// A JSON Web Token.
    Jwt,
    /// Credentials embedded in a URL.
    Url,
}

/// One redaction rule's outcome for this output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionHit {
    /// The rule that matched.
    pub rule_id: String,
    /// The rule family.
    pub kind: RedactionKind,
    /// The mode that was applied.
    pub mode: RedactionMode,
    /// Number of non-overlapping matches replaced or reported.
    pub count: usize,
}

/// Why the output was truncated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TruncatedBy {
    /// The byte budget was exceeded.
    Bytes,
    /// The line ceiling was exceeded.
    Lines,
    /// The producer's capture ceiling was exceeded.
    Capture,
    /// More than one of the above applied.
    Multiple,
}

/// Structured accounting for one processed tool output.
///
/// The kernel stores this on [`crate::ToolResult::output_meta`]; the budget
/// consumer and the audit record read it instead of re-parsing the text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolOutputMeta {
    /// Bytes the producer observed.
    pub bytes_seen: usize,
    /// Whether `bytes_seen` is exact rather than a lower bound.
    pub bytes_seen_exact: bool,
    /// Bytes of the raw output kept before redaction.
    pub bytes_kept_raw: usize,
    /// Bytes of the observed stream not kept, including capture-stage loss.
    pub bytes_omitted: usize,
    /// Bytes of the body kept after redaction; at most `max_bytes`.
    pub bytes_kept: usize,
    /// Bytes returned to the caller, including marker and redaction overhead.
    pub bytes_returned: usize,
    /// Bytes taken by the omission marker, selection header, and continuation footer.
    pub bytes_marker: usize,
    /// Whether the output was truncated.
    pub truncated: bool,
    /// Why it was truncated, when it was.
    pub truncated_by: Option<TruncatedBy>,
    /// Whether invalid UTF-8 was replaced.
    pub lossy: bool,
    /// Whether the producer hit its capture ceiling.
    pub capture_truncated: bool,
    /// Which part of the raw output the producer captured.
    pub capture_edge: CaptureEdge,
    /// The requested line window for a line-range read; `None` for a whole-file
    /// read. A no-args read of a file longer than one page is not whole and
    /// reports the page window here; use `lines_kept` for the visible range.
    pub selection: Option<SelectionFacts>,
    /// Whether the first kept line starts mid-line.
    pub first_line_partial: bool,
    /// Redaction rules that fired, in stable order.
    pub redactions: Vec<RedactionHit>,
    /// The ruleset version that produced `redactions`.
    pub policy_version: String,
    /// Complete file lines represented by the kept body; `0` for a non-line read.
    #[serde(default)]
    pub lines_kept: u32,
    /// Next 1-based line to request when a line read has unshown lines.
    #[serde(default)]
    pub next_start_line: Option<u32>,
}

/// The model-facing text plus its structured accounting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessedOutput {
    /// The text to show the model.
    pub text: String,
    /// What processing did to the raw output.
    pub meta: ToolOutputMeta,
}

/// Why output processing refused its inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum ProcessError {
    /// `raw` exceeds `max_capture_bytes`, or `capture.bytes_seen` is smaller
    /// than `raw.len()`.
    #[error("output capture is inconsistent")]
    CaptureInconsistent,
    /// `max_bytes` exceeds `max_capture_bytes`, or a line or ratio parameter is
    /// invalid.
    #[error("output limits are invalid")]
    LimitInvalid,
    /// The ruleset is unknown, a rule failed to compile, or the allowlist names
    /// an unknown rule.
    #[error("redaction policy is invalid")]
    PolicyInvalid,
}

/// Default body budget for one tool's output, in bytes.
pub const DEFAULT_MAX_BYTES: usize = 64 * 1024;
/// Default capture ceiling, four times the body budget.
pub const DEFAULT_MAX_CAPTURE_BYTES: usize = 4 * DEFAULT_MAX_BYTES;
/// Default line ceiling for built-in tools.
pub const DEFAULT_MAX_LINES: usize = 2000;
/// How far backwards to snap to a line boundary, in bytes.
pub const LINE_SNAP_BYTES: usize = 256;
/// Default share of the body budget given to the head, in basis points.
pub const DEFAULT_HEAD_RATIO_BP: u16 = 7000;
