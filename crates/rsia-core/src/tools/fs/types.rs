//! Wire arguments, the read record, and the coverage object (spec 49 §3).

use rsia_protocol::{SessionId, Timestamp, WorkspaceId};
use serde::{Deserialize, Serialize};

/// Fixed cap on captured raw bytes for one read (spec 141 §4.5).
pub const DEFAULT_MAX_CAPTURE_BYTES: usize = 256 * 1024;
/// Default `fs.list` depth (spec 49 §3).
pub const DEFAULT_LIST_DEPTH: u8 = 1;
/// Hard ceiling on `fs.list` depth (spec 49 §3).
pub const MAX_LIST_DEPTH: u8 = 4;
/// Hard ceiling on the number of `fs.list` entries (spec 49 §3).
pub const LIST_ENTRY_LIMIT: usize = 200;
/// Bytes sniffed for NUL when probing for a binary file (spec 49 §3).
pub const BINARY_SNIFF_BYTES: usize = 8192;
/// Streaming buffer size for the whole-file digest and line count (spec 49 §3).
pub const HASH_BUFFER_BYTES: usize = 64 * 1024;
/// Hard ceiling on the bytes one `fs.write` may supply (spec 50).
pub const MAX_WRITE_BYTES: usize = 8 * 1024 * 1024;
/// Hard ceiling on the file an `fs.edit` may read or produce (spec 50).
pub const MAX_EDIT_FILE_BYTES: usize = 64 * 1024 * 1024;
/// Streaming buffer size for the pre-write whole-file digest (spec 50).
pub const WRITE_HASH_BUFFER_BYTES: usize = 64 * 1024;
/// Rename retries before a busy target becomes `TargetBusy` on Windows (spec 50).
pub const WINDOWS_RENAME_RETRY_LIMIT: u32 = 8;

/// Arguments of `fs.read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsReadArgs {
    /// The path to read, relative to the session cwd or absolute.
    pub path: String,
    /// First line to read, 1-based and inclusive.
    pub start_line: Option<u32>,
    /// Last line to read, 1-based and inclusive.
    pub end_line: Option<u32>,
    /// One sentence for the approver; never used in any decision (spec 301.1 §3.1).
    pub reason: Option<String>,
}

/// Arguments of `fs.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsListArgs {
    /// Directory to list; defaults to `.`.
    pub path: Option<String>,
    /// Recursion depth; defaults to [`DEFAULT_LIST_DEPTH`].
    pub depth: Option<u8>,
    /// Whether hidden entries are listed; defaults to false.
    pub include_hidden: Option<bool>,
    /// One sentence for the approver; never used in any decision (spec 301.1 §3.1).
    pub reason: Option<String>,
}

/// Arguments of `fs.write`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsWriteArgs {
    /// The path to write, relative to the session cwd or absolute.
    pub path: String,
    /// The complete new content, as UTF-8.
    pub content: String,
    /// Refuse to overwrite an existing target; defaults to false.
    pub create_only: Option<bool>,
    /// Skip the read-record gate; still requires approval.
    pub force_write: Option<bool>,
    /// One sentence for the approver; never used in any decision (spec 301.1 §3.1).
    pub reason: Option<String>,
}

/// Arguments of `fs.edit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsEditArgs {
    /// The path to edit, relative to the session cwd or absolute.
    pub path: String,
    /// The exact text to replace.
    pub old: String,
    /// The replacement text.
    pub new: String,
    /// Replace every non-overlapping match; defaults to false.
    pub replace_all: Option<bool>,
    /// One sentence for the approver; never used in any decision (spec 301.1 §3.1).
    pub reason: Option<String>,
}

/// What a write did to the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteOperation {
    /// The target did not exist and was created.
    Create,
    /// The target existed and was replaced.
    Update,
    /// The new content matched the existing file, so nothing was written.
    Unchanged,
}

/// The result of one `fs.write` or `fs.edit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteOutcome {
    /// The canonical absolute path that was written.
    pub path: String,
    /// What happened to the target.
    pub operation: WriteOperation,
    /// The hash of the replaced content, when it was known.
    pub old_hash: Option<String>,
    /// The SHA-256 of the exact bytes written.
    pub new_hash: String,
    /// The bytes committed; zero for [`WriteOperation::Unchanged`].
    pub bytes_written: usize,
    /// Whether the content changed.
    pub changed: bool,
    /// Whether the session's read record was rebuilt after the write.
    pub baseline_updated: bool,
    /// Whether the directory fsync had to be skipped.
    pub durability_degraded: bool,
}

/// The line coverage of one content hash, accumulated across reads.
///
/// Serialized into `file_reads.ranges_json` as the fixed v1 object; see spec
/// 49 §3. A stored object with a missing field is corrupt, so no field
/// carries `#[serde(default)]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadCoverage {
    /// The JSON encoding version; v1 is 1.
    #[serde(rename = "v")]
    pub version: u32,
    /// 1-based closed ranges, sorted and merged.
    pub ranges: Vec<(u32, u32)>,
    /// The line count of the hashed file version.
    pub total_lines: u32,
    /// The byte size of the hashed file version.
    pub file_bytes: u64,
    /// Whether `ranges` covers `[1, total_lines]` with no gaps.
    pub complete: bool,
    /// Whether any read of this hash version hit a redaction rule.
    pub redacted: bool,
    /// Whether any read of this hash version was lossily converted.
    pub lossy: bool,
}

/// One `file_reads` row: the baseline spec 50's write gate consults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadRecord {
    /// The session that read the file.
    pub session_id: SessionId,
    /// The workspace the file belongs to.
    pub workspace_id: WorkspaceId,
    /// The canonical absolute path that was read.
    pub canonical_path: String,
    /// The whole-file SHA-256 as 64 lowercase hex digits.
    pub content_hash: String,
    /// The accumulated line coverage for this hash.
    pub coverage: ReadCoverage,
    /// When the record was last updated.
    pub read_at: Timestamp,
}

/// The facts one read contributes to coverage merging.
#[derive(Debug, Clone, Copy)]
pub struct CoverageInput<'a> {
    /// The whole-file hash observed by this read.
    pub content_hash: &'a str,
    /// The line count observed by this read.
    pub total_lines: u32,
    /// The byte size observed by this read.
    pub file_bytes: u64,
    /// The lines this read showed the model, when any.
    pub contribution: Option<(u32, u32)>,
    /// Whether this read may add its range to coverage.
    pub contributes: bool,
    /// Whether spec 46 reported no truncation, no redaction, and no loss.
    pub qualifying: bool,
    /// Whether this read covered the whole file.
    pub whole: bool,
    /// Whether this read hit a redaction rule.
    pub redacted: bool,
    /// Whether this read was lossily converted.
    pub lossy: bool,
    /// Whether this read found a binary file.
    pub binary: bool,
}
