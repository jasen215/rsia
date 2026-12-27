//! The single-pass read engine behind `fs.read` (spec 49 §3.2-§3.5).
//!
//! One open file handle produces the whole-file SHA-256, the line count, the
//! selection window, and the bounded head capture in a single pass. The open
//! and post-read checks live in [`engine`], so a replaced or concurrently
//! rewritten file never yields content.

use std::path::{Path, PathBuf};

use rsia_extension::{CancelToken, CaptureFacts, SelectionFacts};

use super::error::FsError;

use engine::Failure;

mod beneath;
mod engine;

pub use beneath::{read_file_beneath, read_file_beneath_nofollow};

/// Summary returned in place of the content of a binary file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BinaryInfo {
    /// The frozen media type for the file's extension.
    pub media_type: &'static str,
}

/// One resolved `fs.read` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadRequest {
    /// The canonical path to read.
    pub path: PathBuf,
    /// First line to read, 1-based and inclusive.
    pub start_line: Option<u32>,
    /// Last line to read, 1-based and inclusive.
    pub end_line: Option<u32>,
    /// Whether the model supplied either range bound.
    pub range_requested: bool,
    /// Cap on captured raw bytes.
    pub max_capture_bytes: usize,
}

/// Everything one successful read observed.
#[derive(Debug, Clone, PartialEq)]
pub struct ReadOutcome {
    /// The captured head of the selection window, empty for a binary file.
    pub raw: Vec<u8>,
    /// The whole-file SHA-256 as 64 lowercase hex digits.
    pub content_hash: String,
    /// The whole-file line count.
    pub total_lines: u32,
    /// The whole-file byte size.
    pub file_bytes: u64,
    /// The line window this read exposed, `None` for a whole-file read.
    pub selection: Option<SelectionFacts>,
    /// What the producer captured.
    pub capture: CaptureFacts,
    /// The binary summary, `None` for a text file.
    pub binary: Option<BinaryInfo>,
}

/// Deterministic seams in the read protocol, used only by unit tests.
#[doc(hidden)]
pub struct ReadHooks<'a> {
    /// Runs after the pre-open identity and before the open.
    #[doc(hidden)]
    pub after_identity: &'a dyn Fn(),
    /// Runs with the byte offset after every chunk and once more at the end.
    #[doc(hidden)]
    pub after_chunk: &'a dyn Fn(u64),
}

/// Reads `request` with no diagnostic hooks.
///
/// # Errors
///
/// Returns the normalized [`FsError`] for an invalid range, an unavailable or
/// non-regular path, cancellation, an identity change, or a twice-unstable
/// read.
pub fn read_file(request: &ReadRequest, cancel: &CancelToken) -> Result<ReadOutcome, FsError> {
    read_file_with_hooks(
        request,
        cancel,
        &ReadHooks {
            after_identity: &noop_identity,
            after_chunk: &noop_chunk,
        },
    )
}

/// Reads `request`, calling `hooks` at the deterministic seams.
///
/// This is the real implementation; [`read_file`] is its no-op wrapper.
///
/// # Errors
///
/// Same as [`read_file`].
#[doc(hidden)]
pub fn read_file_with_hooks(
    request: &ReadRequest,
    cancel: &CancelToken,
    hooks: &ReadHooks<'_>,
) -> Result<ReadOutcome, FsError> {
    validate_range(request)?;
    match engine::read_attempt(request, cancel, hooks) {
        Ok(outcome) => Ok(outcome),
        Err(Failure::Fatal(error)) => Err(error),
        Err(Failure::Unstable) => match engine::read_attempt(request, cancel, hooks) {
            Ok(outcome) => Ok(outcome),
            Err(Failure::Fatal(error)) => Err(error),
            Err(Failure::Unstable) => Err(engine::unstable(&request.path)),
        },
    }
}

/// Hashes the current file without capturing content (spec 49 §3.6).
///
/// # Errors
///
/// Returns the normalized [`FsError`] for an unavailable or non-regular path,
/// an identity change, or a twice-unstable read.
pub fn digest_current(path: &Path) -> Result<String, FsError> {
    match engine::digest_attempt(path) {
        Ok(digest) => Ok(digest),
        Err(Failure::Fatal(error)) => Err(error),
        Err(Failure::Unstable) => match engine::digest_attempt(path) {
            Ok(digest) => Ok(digest),
            Err(Failure::Fatal(error)) => Err(error),
            Err(Failure::Unstable) => Err(engine::unstable(path)),
        },
    }
}

fn validate_range(request: &ReadRequest) -> Result<(), FsError> {
    if request.start_line == Some(0) {
        return Err(FsError::invalid_params(
            "start_line",
            "must be 1 or greater",
        ));
    }
    if request.end_line == Some(0) {
        return Err(FsError::invalid_params("end_line", "must be 1 or greater"));
    }
    if let (Some(start), Some(end)) = (request.start_line, request.end_line)
        && end < start
    {
        return Err(FsError::invalid_params(
            "end_line",
            "must not be before start_line",
        ));
    }
    Ok(())
}

fn noop_identity() {}

fn noop_chunk(_: u64) {}

#[cfg(test)]
mod tests;
